import { convertToParamMap } from '@angular/router';

import { parseIndicatorQuery } from './indicator-list.component';

describe('parseIndicatorQuery', () => {
  it('defaults to active indicators, most recently updated first', () => {
    const q = parseIndicatorQuery(convertToParamMap({}));

    expect(q.status).toEqual(['ACTIVE']);
    expect(q.type).toEqual([]);
    expect(q.sort).toBe('updatedAt');
    expect(q.direction).toBe('desc');
  });

  it('keeps only known values from the URL', () => {
    const q = parseIndicatorQuery(convertToParamMap({
      type: 'URL,HOSTNAME', verdict: 'MALICIOUS,EVIL', tlp: 'RED,PURPLE', sort: 'reputation', dir: 'asc', size: '50'
    }));

    expect(q.type).toEqual(['URL']);
    expect(q.verdict).toEqual(['MALICIOUS']);
    expect(q.tlp).toEqual(['RED']);
    expect(q.sort).toBe('reputation');
    expect(q.direction).toBe('asc');
    expect(q.size).toBe(50);
  });
});

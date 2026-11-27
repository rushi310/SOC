import { IndicatorDetail, ReportDetail } from '../features/threat-intelligence/models/intel.models';

/** Test-only factories (imported from *.spec.ts files only). */
export function makeIndicator(overrides: Partial<IndicatorDetail> = {}): IndicatorDetail {
  return {
    id: 'ioc-1', type: 'DOMAIN', value: 'cdn-update.example', hashAlgorithm: null, reputation: 50, confidence: 0,
    scoreSource: 'NONE', verdict: 'UNKNOWN', status: 'ACTIVE', expired: false, tlp: 'AMBER', source: 'Analyst',
    tags: ['c2'], actorId: null, actorName: null, campaignId: null, campaignName: null, alertCount: 0,
    investigationCount: 0, lastEnrichedAt: null, updatedAt: '2026-11-27T10:00:00Z', description: null, firstSeen: null,
    lastSeen: null, expiresAt: null, createdByName: 'Ira', createdAt: '2026-11-27T10:00:00Z', version: 2,
    capabilities: { manage: true }, ...overrides
  };
}

export function makeReport(overrides: Partial<ReportDetail> = {}): ReportDetail {
  return {
    id: 'r-1', reference: 'TIR-000001', title: 'Paper Lantern', tlp: 'AMBER', status: 'DRAFT', actorName: null,
    campaignName: null, authorName: 'Ira', indicatorCount: 0, publishedAt: null, updatedAt: '2026-11-27T10:00:00Z',
    summary: 'Invoice lures', body: 'Details', actorId: null, campaignId: null, createdAt: '2026-11-27T10:00:00Z',
    version: 1, capabilities: { manage: true }, ...overrides
  };
}

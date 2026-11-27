import { InvestigationDetail, ObservableItem } from '../features/investigations/models/investigation.models';

/** Test-only factories (imported from *.spec.ts files only). */
export function makeInvestigation(overrides: Partial<InvestigationDetail> = {}): InvestigationDetail {
  return {
    id: 'v-1', reference: 'INV-000001', title: 'Beaconing from finance workstation', status: 'ACTIVE', priority: 'HIGH',
    verdict: null, ownerId: null, ownerName: null, alertCount: 1, incidentCount: 0, observableCount: 2,
    createdAt: '2026-11-27T10:00:00Z', updatedAt: '2026-11-27T10:00:00Z', hypothesis: 'C2 or updater?',
    conclusion: null, createdById: 'u-9', createdByName: 'Sam', concludedAt: null, version: 3, relationshipCount: 1,
    evidenceCount: 0, noteCount: 0, indicatorCount: 0, allowedTransitions: ['ON_HOLD', 'CONCLUDED'],
    capabilities: { manage: true, promote: false },
    ...overrides
  };
}

export function makeObservable(overrides: Partial<ObservableItem> = {}): ObservableItem {
  return {
    id: 'o-1', type: 'IP_ADDRESS', value: '203.0.113.45', note: null, addedByName: 'Sam',
    addedAt: '2026-11-27T10:05:00Z', relationshipCount: 0, indicatorId: null,
    indicatorReputation: null, indicatorVerdict: null, ...overrides
  };
}

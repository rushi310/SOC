import { IncidentDetail } from '../features/incidents/models/incident.models';

/** Test-only factory (imported from *.spec.ts files only). */
export function makeIncident(overrides: Partial<IncidentDetail> = {}): IncidentDetail {
  return {
    id: 'i-1', reference: 'INC-000001', title: 'Ransomware on finance', severity: 'CRITICAL', status: 'INVESTIGATING',
    category: 'MALWARE', assigneeId: null, assigneeName: null, slaDueAt: '2026-11-27T14:00:00Z', slaBreached: false,
    alertCount: 2, createdAt: '2026-11-27T10:00:00Z', updatedAt: '2026-11-27T10:00:00Z', description: null,
    createdById: 'u-9', createdByName: 'Sam', resolutionSummary: null, resolvedAt: null, closedAt: null, version: 4,
    openTaskCount: 0, evidenceCount: 0, outstandingContainmentCount: 0, allowedTransitions: ['CONTAINED', 'IN_REVIEW'],
    capabilities: { update: true, contain: true, approveContainment: false },
    ...overrides
  };
}

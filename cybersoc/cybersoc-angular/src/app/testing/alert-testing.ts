import { AlertDetail } from '../features/alerts/models/alert.models';

/** Test-only factory (imported from *.spec.ts files only). */
export function makeAlert(overrides: Partial<AlertDetail> = {}): AlertDetail {
  return {
    id: 'a-1', reference: 'ALT-000001', title: 'Suspicious PowerShell', severity: 'HIGH', status: 'NEW', source: 'EDR',
    sourceIp: '10.0.0.5', destinationIp: '10.0.0.9', riskScore: 70, assigneeId: null, assigneeName: null,
    incidentId: null, incidentReference: null, detectedAt: '2026-11-27T10:00:00Z', description: 'desc',
    integrationName: 'EDR', disposition: null, resolutionNote: null, occurredAt: null, closedAt: null,
    updatedAt: '2026-11-27T10:00:00Z', version: 3, allowedActions: ['ASSIGN', 'START', 'ESCALATE', 'CLOSE', 'COMMENT'],
    ...overrides
  };
}

import { AssetDetail } from '../features/assets/models/asset.models';
import { ExposureDetail } from '../features/exposure/models/exposure.models';

/** Test-only factories (imported from *.spec.ts files only). */
export function makeAsset(overrides: Partial<AssetDetail> = {}): AssetDetail {
  return {
    summary: { id: 'as-1', reference: 'AST-000001', hostname: 'fin-ws-042', assetType: 'ENDPOINT', criticality: 'HIGH',
      environment: 'CORPORATE', dataClassification: 'CONFIDENTIAL', ipAddress: '10.20.1.42', operatingSystem: 'Windows 11',
      ownerId: null, ownerName: null, ownerTeam: 'Finance IT', internetFacing: false, tags: ['finance', 'workstation'],
      status: 'ACTIVE', riskScore: 71, lastSeenAt: '2026-11-27T10:00:00Z' },
    description: null, businessUnit: 'Finance', location: null, source: 'MANUAL', firstSeenAt: '2025-01-01T00:00:00Z',
    retiredAt: null, createdAt: '2025-01-01T00:00:00Z', updatedAt: '2026-11-20T00:00:00Z', createdByName: 'Alex', version: 3,
    capabilities: { manage: true }, ...overrides
  };
}

export function makeExposure(overrides: Partial<ExposureDetail> = {}): ExposureDetail {
  return {
    summary: { id: 'ex-1', reference: 'EXP-000001', assetId: 'as-1', assetReference: 'AST-000001', hostname: 'web-portal-01',
      assetCriticality: 'CRITICAL', kind: 'VULNERABILITY', vulnerabilityId: 'v-1', externalId: 'SYN-2026-0001',
      title: 'Remote code execution', severity: 'CRITICAL', port: null, status: 'OPEN', riskScore: 100, assigneeId: null,
      assigneeName: null, dueAt: '2026-11-20T00:00:00Z', overdue: true, firstSeenAt: '2026-11-13T00:00:00Z',
      lastSeenAt: '2026-11-27T00:00:00Z', acceptedUntil: null },
    details: null, source: 'SIMULATED_SCAN', riskFactors: [{ label: 'CVSS 9.8', effect: 'base 98' }], resolutionNote: null,
    resolvedAt: null, acceptedByName: null, acceptanceReason: null, createdByName: null, createdAt: '2026-11-13T00:00:00Z',
    updatedAt: '2026-11-13T00:00:00Z', version: 2, vulnerability: null,
    allowedActions: ['START_REMEDIATION', 'REMEDIATE', 'ACCEPT_RISK', 'MARK_FALSE_POSITIVE', 'ASSIGN', 'COMMENT'], ...overrides
  };
}

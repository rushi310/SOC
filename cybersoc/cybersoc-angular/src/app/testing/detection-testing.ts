import { Definition, RuleDetail, TestRun } from '../features/detection-engineering/models/detection.models';

/** Test-only factories (imported from *.spec.ts files only). */
export function makeDefinition(overrides: Partial<Definition> = {}): Definition {
  return {
    versionNo: 1, query: 'event.type = authentication and auth.outcome = failure', groupBy: ['source.ip'], threshold: 10,
    windowMinutes: 10, severity: 'HIGH', changeNote: 'Initial version', createdByName: 'Chris', createdAt: '2026-11-27T10:00:00Z',
    ...overrides
  };
}

export function makeRule(overrides: Partial<RuleDetail> = {}): RuleDetail {
  return {
    id: 'rule-1', reference: 'DET-000001', name: 'Password spray', description: 'Many failures', status: 'DRAFT',
    latestVersion: 1, deployedVersion: null, pendingChanges: false, latest: makeDefinition(), deployed: null,
    techniques: [{ id: 'T1110.003', name: 'Password Spraying' }], ownerName: 'Chris', createdByName: 'Chris',
    deployedByName: null, deployedAt: null, lastEvaluatedAt: null, testCaseCount: 0, latestVersionPassed: null,
    deployBlockedReason: 'Version 1 has not been tested yet.', alertsLast7Days: 0, createdAt: '2026-11-27T10:00:00Z',
    updatedAt: '2026-11-27T10:00:00Z', version: 3, allowedActions: ['DEPRECATE'], capabilities: { manage: true, deploy: true },
    ...overrides
  };
}

export function makeTestRun(overrides: Partial<TestRun> = {}): TestRun {
  return {
    id: 'run-1', versionNo: 1, passed: true, casesTotal: 2, casesPassed: 2,
    cases: [{ caseId: 'c-1', name: 'Failure counts', expectMatch: true, matched: true, passed: true }],
    backtestFrom: '2026-11-20T10:00:00Z', backtestTo: '2026-11-27T10:00:00Z', backtestMatches: 30, backtestAlerts: 2,
    samples: [{ keys: { 'source.ip': '203.0.113.77' }, windowStart: '2026-11-26T10:00:00Z', count: 15,
      firstSeen: '2026-11-26T10:01:00Z', lastSeen: '2026-11-26T10:03:00Z' }],
    runByName: 'Chris', createdAt: '2026-11-27T10:00:00Z', ...overrides
  };
}

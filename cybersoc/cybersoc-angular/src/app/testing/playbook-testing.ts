import { PlaybookDetail, RunDetail, RunStep } from '../features/playbooks/models/playbook.models';

/** Test-only factories (imported from *.spec.ts files only). */
export function makePlaybook(overrides: Partial<PlaybookDetail> = {}): PlaybookDetail {
  return {
    summary: { id: 'pb-1', reference: 'PBK-000001', name: 'Disable compromised account', status: 'ACTIVE', triggerType: 'MANUAL',
      stepCount: 2, runsLast7Days: 1, lastRunAt: null, lastRunStatus: null, updatedAt: '2026-11-27T10:00:00Z' },
    description: 'Four-eyes', conditions: { minSeverity: null, sources: [], titleContains: null },
    steps: [
      { step: { key: 'approve', name: 'Approve', type: 'APPROVAL', integrationId: null, action: null, params: null, maxAttempts: 1,
        backoffSeconds: 0, onFailure: 'STOP', channel: null, message: null, instructions: 'Confirm {{input.user}}' }, integrationName: null },
      { step: { key: 'isolate', name: 'Isolate', type: 'ACTION', integrationId: 'int-1', action: 'isolate_host',
        params: { host: '{{input.host}}' }, maxAttempts: 3, backoffSeconds: 30, onFailure: 'STOP', channel: null, message: null,
        instructions: null }, integrationName: 'Endpoint Detection' }
    ],
    maxRunsPerHour: 10, createdByName: 'Priya', createdAt: '2026-11-20T10:00:00Z', version: 4,
    capabilities: { manage: true, run: true }, ...overrides
  };
}

export function makeRunStep(overrides: Partial<RunStep> = {}): RunStep {
  return {
    id: 'rs-1', index: 0, key: 'approve', name: 'Approve', type: 'APPROVAL', status: 'WAITING_APPROVAL', attempts: 0,
    maxAttempts: 1, nextAttemptAt: null, output: null, error: null, decidedByName: null, decisionNote: null,
    startedAt: '2026-11-27T10:00:00Z', finishedAt: null, definition: makePlaybook().steps[0].step, history: [], ...overrides
  };
}

export function makeRun(overrides: Partial<RunDetail> = {}): RunDetail {
  return {
    summary: { id: 'run-1', reference: 'RUN-000001', playbookId: 'pb-1', playbookName: 'Disable compromised account',
      triggerType: 'MANUAL', status: 'WAITING_APPROVAL', alertId: null, alertReference: null, startedByName: 'Sam',
      startedAt: '2026-11-27T10:00:00Z', finishedAt: null, error: null, currentStep: 'Approve' },
    context: { 'input.user': 'corp\\j.alvarez' }, steps: [makeRunStep()], capabilities: { run: true, approve: true }, ...overrides
  };
}

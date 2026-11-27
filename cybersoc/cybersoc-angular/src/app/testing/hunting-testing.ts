import { Dashboard, HuntDetail, RunDetail } from '../features/threat-hunting/models/hunting.models';
import { makeEvent } from './telemetry-testing';

/** Test-only factories (imported from *.spec.ts files only). */
export function makeHunt(overrides: Partial<HuntDetail> = {}): HuntDetail {
  return {
    id: 'hunt-1', reference: 'HNT-000001', title: 'Office spawning PowerShell', hypothesis: 'Macros start PowerShell',
    query: 'event.type = process and process.parent_name = winword.exe', status: 'ACTIVE', outcome: null, conclusion: null,
    ownerName: 'Taylor', createdByName: 'Taylor', techniques: [{ id: 'T1059.001', name: 'PowerShell' }], runCount: 1,
    lastRunAt: '2026-11-27T10:00:00Z', lastMatchCount: 1, alertCount: 0, investigationCount: 0, ruleCount: 0,
    concludedAt: null, createdAt: '2026-11-26T10:00:00Z', updatedAt: '2026-11-27T10:00:00Z', version: 4,
    capabilities: { manage: true, investigate: true, promote: true }, ...overrides
  };
}

export function makeRunDetail(overrides: Partial<RunDetail> = {}): RunDetail {
  return {
    run: {
      id: 'run-1', query: 'event.type = process and process.parent_name = winword.exe', from: '2026-11-20T10:00:00Z',
      to: '2026-11-27T10:00:00Z', matchCount: 1, aggregated: false, truncated: false, durationMs: 12, runByName: 'Taylor',
      createdAt: '2026-11-27T10:00:00Z'
    },
    groupBy: [], events: [makeEvent()], groups: [], simulated: true, ...overrides
  };
}

export function makeDashboard(overrides: Partial<Dashboard> = {}): Dashboard {
  return {
    hunts: { active: 3, concluded: 2, threatFound: 1 }, runsLast7Days: 4, alertsRaised: 1, investigationsLinked: 1,
    runsByDay: [{ day: '2026-11-26', count: 1 }, { day: '2026-11-27', count: 3 }],
    telemetryLast24h: { PROCESS: 120, DNS: 80 },
    telemetryByDay: [{ day: '2026-11-26', count: 300 }, { day: '2026-11-27', count: 150 }],
    recentRuns: [{ huntId: 'hunt-1', reference: 'HNT-000001', title: 'Office spawning PowerShell', matchCount: 3,
      runByName: 'Taylor', createdAt: '2026-11-27T10:00:00Z' }],
    techniques: [{ id: 'T1059.001', name: 'PowerShell', hunts: 2, activeRules: 1 },
      { id: 'T1048', name: 'Exfiltration Over Alternative Protocol', hunts: 1, activeRules: 0 }],
    simulated: true, ...overrides
  };
}

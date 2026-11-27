import { EventRow } from '../shared/telemetry/telemetry.models';

/** Test-only factories (imported from *.spec.ts files only). */
export function makeEvent(overrides: Partial<EventRow> = {}): EventRow {
  return {
    id: 'ev-1', occurredAt: '2026-11-27T09:00:00Z', eventType: 'PROCESS', sensor: 'SIM-EDR', action: null,
    hostName: 'fin-ws-042', userName: 'corp\\j.alvarez', sourceIp: null, destinationIp: null, destinationPort: null,
    protocol: null, bytesOut: null, processName: 'powershell.exe', commandLine: 'powershell -enc AAAA',
    parentProcess: 'winword.exe', filePath: null, fileHash: null, dnsQuery: null, authOutcome: null, authMethod: null,
    simulated: true, ...overrides
  };
}

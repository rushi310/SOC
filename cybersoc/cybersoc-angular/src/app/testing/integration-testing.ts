import { CatalogEntry, IntegrationDetail } from '../features/integrations/models/integration.models';

/** Test-only factories (imported from *.spec.ts files only). */
export function makeCatalogEntry(overrides: Partial<CatalogEntry> = {}): CatalogEntry {
  return {
    type: 'SIM_EDR', category: 'EDR', displayName: 'Endpoint detection and response (simulated)', description: 'EDR',
    simulated: true, ingests: true,
    fields: [
      { key: 'baseUrl', label: 'API base URL', type: 'URL', required: true, secret: false, options: [], defaultValue: 'https://edr.example', help: null },
      { key: 'apiKey', label: 'API key', type: 'SECRET', required: false, secret: true, options: [], defaultValue: null, help: null },
      { key: 'failureMode', label: 'Simulated failure mode', type: 'SELECT', required: true, secret: false,
        options: ['NONE', 'TRANSIENT', 'OUTAGE'], defaultValue: 'NONE', help: null }
    ],
    actions: [{ key: 'isolate_host', label: 'Isolate host', description: 'Isolate', params: [{ key: 'host', label: 'Host name', type: 'HOST', required: true }] }],
    ...overrides
  };
}

export function makeIntegration(overrides: Partial<IntegrationDetail> = {}): IntegrationDetail {
  return {
    summary: {
      id: 'int-1', name: 'Endpoint Detection', category: 'EDR', connectorType: 'SIM_EDR', vendor: 'Simulated EDR',
      status: 'HEALTHY', enabled: true, simulated: true, lastEventAt: '2026-11-27T10:00:00Z', healthCheckedAt: '2026-11-27T10:00:00Z',
      healthMessage: 'SIMULATED: connection test passed', consecutiveFailures: 0, eventsIngested: 120, alertsIngested: 3, alertsLast24h: 2
    },
    config: { baseUrl: 'https://edr.corp.example', failureMode: 'NONE' }, secretsSet: ['apiKey'], hasIngestToken: false,
    ingestTokenHint: null, ingests: true, actions: makeCatalogEntry().actions, secretStorageAvailable: true,
    createdByName: 'Alex', createdAt: '2026-11-20T10:00:00Z', updatedAt: '2026-11-27T10:00:00Z', version: 2,
    capabilities: { manage: true }, ...overrides
  };
}

/** Mirrors com.cybersoc.integration.IntegrationDtos and the connector SPI on the backend. */

export type FieldType = 'TEXT' | 'URL' | 'SECRET' | 'SELECT' | 'NUMBER';

export interface ConfigField {
  key: string;
  label: string;
  type: FieldType;
  required: boolean;
  secret: boolean;
  options: string[];
  defaultValue: string | null;
  help: string | null;
}

export interface ActionParam {
  key: string;
  label: string;
  type: string;
  required: boolean;
}

export interface ActionDefinition {
  key: string;
  label: string;
  description: string;
  params: ActionParam[];
}

export interface CatalogEntry {
  type: string;
  category: string;
  displayName: string;
  description: string;
  simulated: boolean;
  ingests: boolean;
  fields: ConfigField[];
  actions: ActionDefinition[];
}

export type HealthStatus = 'HEALTHY' | 'DEGRADED' | 'DOWN' | 'DISABLED';

export interface IntegrationSummary {
  id: string;
  name: string;
  category: string;
  connectorType: string;
  vendor: string;
  status: HealthStatus;
  enabled: boolean;
  simulated: boolean;
  lastEventAt: string | null;
  healthCheckedAt: string | null;
  healthMessage: string | null;
  consecutiveFailures: number;
  eventsIngested: number;
  alertsIngested: number;
  alertsLast24h: number;
}

export interface IntegrationDetail {
  summary: IntegrationSummary;
  config: Record<string, string>;
  secretsSet: string[];
  hasIngestToken: boolean;
  ingestTokenHint: string | null;
  ingests: boolean;
  actions: ActionDefinition[];
  secretStorageAvailable: boolean;
  createdByName: string | null;
  createdAt: string;
  updatedAt: string;
  version: number;
  capabilities: { manage: boolean };
}

export interface HealthCheck {
  id: string;
  status: Exclude<HealthStatus, 'DISABLED'>;
  latencyMs: number;
  message: string;
  simulated: boolean;
  checkedByName: string | null;
  checkedAt: string;
}

export interface IngestBatch {
  id: string;
  channel: 'PUSH' | 'PULL';
  received: number;
  eventsStored: number;
  alertsRaised: number;
  rejected: number;
  errors: { index: number; message: string }[];
  receivedAt: string;
}

export interface TokenResponse {
  token: string;
  hint: string;
}

export interface AvailableAction {
  integrationId: string;
  integrationName: string;
  connectorType: string;
  status: HealthStatus;
  action: ActionDefinition;
}

/** Material icon per category. */
export function categoryIcon(category: string): string {
  switch (category) {
    case 'SIEM': return 'hub';
    case 'EDR': return 'computer';
    case 'FIREWALL': return 'local_fire_department';
    case 'IDENTITY': return 'badge';
    case 'EMAIL': return 'mail';
    case 'THREAT_INTEL': return 'travel_explore';
    default: return 'receipt_long';
  }
}

/** Splits settings into secret and non-secret values for a create/update request. */
export function splitValues(fields: ConfigField[], values: Record<string, string>, includeEmptySecrets: boolean):
  { config: Record<string, string>; secrets: Record<string, string> } {
  const config: Record<string, string> = {};
  const secrets: Record<string, string> = {};
  for (const field of fields) {
    const value = (values[field.key] ?? '').trim();
    if (field.secret) {
      if (value || includeEmptySecrets) {
        secrets[field.key] = value;
      }
    } else if (value) {
      config[field.key] = value;
    }
  }
  return { config, secrets };
}

/** A copy-paste example of pushing one record (the token is a placeholder, never the real one). */
export function curlExample(origin: string): string {
  return `curl -X POST ${origin}/api/v1/ingest/events \\\n  -H "Content-Type: application/json" \\\n`
    + `  -H "X-Ingest-Token: csi_…" \\\n  -d '{"events":[{"kind":"alert","title":"Test alert","severity":"LOW"}]}'`;
}

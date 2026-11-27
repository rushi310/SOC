/** Mirrors com.cybersoc.telemetry.TelemetryDtos and com.cybersoc.attack.AttackCatalog on the backend. */

export const SEVERITY_LEVELS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const;
export type SeverityLevel = typeof SEVERITY_LEVELS[number];

export type FieldType = 'STRING' | 'ENUM' | 'IP' | 'NUMBER';

export interface FieldInfo {
  name: string;
  type: FieldType;
  description: string;
  operators: string[];
  values: string[];
}

export interface QueryError {
  message: string;
  /** 0-based character offset of the problem. */
  position: number;
  length: number;
}

export interface ValidationResult {
  valid: boolean;
  errors: QueryError[];
  aggregated: boolean;
  groupBy: string[];
  fields: string[];
}

/** One synthetic telemetry event. Every event is SIMULATED until real integrations exist. */
export interface EventRow {
  id: string;
  occurredAt: string;
  eventType: string;
  sensor: string;
  action: string | null;
  hostName: string | null;
  userName: string | null;
  sourceIp: string | null;
  destinationIp: string | null;
  destinationPort: number | null;
  protocol: string | null;
  bytesOut: number | null;
  processName: string | null;
  commandLine: string | null;
  parentProcess: string | null;
  filePath: string | null;
  fileHash: string | null;
  dnsQuery: string | null;
  authOutcome: string | null;
  authMethod: string | null;
  simulated: boolean;
}

export interface GroupRow {
  keys: Record<string, string | null>;
  count: number;
  firstSeen: string;
  lastSeen: string;
}

export interface QueryResult {
  query: string;
  aggregated: boolean;
  groupBy: string[];
  matchCount: number;
  events: EventRow[];
  groups: GroupRow[];
  truncated: boolean;
  from: string;
  to: string;
  durationMs: number;
  simulated: boolean;
}

/** A group that reached a rule's threshold within one window (backtests). */
export interface AlertGroup {
  keys: Record<string, string | null>;
  windowStart: string;
  count: number;
  firstSeen: string;
  lastSeen: string;
}

export interface AttackTechnique {
  id: string;
  name: string;
  parentId: string | null;
}

export interface AttackTactic {
  id: string;
  name: string;
  techniques: AttackTechnique[];
}

export interface TechniqueRef {
  id: string;
  name: string;
}

/** Time ranges offered for running queries (the API allows at most 31 days). */
export const TIME_RANGES = [
  { label: 'Last hour', hours: 1 },
  { label: 'Last 24 hours', hours: 24 },
  { label: 'Last 7 days', hours: 24 * 7 },
  { label: 'Last 30 days', hours: 24 * 30 }
] as const;

/** ISO start of a range ending now. */
export function rangeStart(hours: number, now = new Date()): string {
  return new Date(now.getTime() - hours * 3_600_000).toISOString();
}

/** The interesting parts of an event, in one line. */
export function describeEvent(e: EventRow): string {
  const parts = [
    e.processName && `${e.processName}${e.parentProcess ? ' ← ' + e.parentProcess : ''}`,
    e.dnsQuery && `query ${e.dnsQuery}`,
    e.authOutcome && `sign-in ${e.authOutcome.toLowerCase()}${e.authMethod ? ' (' + e.authMethod.toLowerCase() + ')' : ''}`,
    (e.sourceIp || e.destinationIp) &&
      `${e.sourceIp ?? '?'} → ${e.destinationIp ?? '?'}${e.destinationPort !== null ? ':' + e.destinationPort : ''}`,
    e.bytesOut !== null && `${formatBytes(e.bytesOut)} out`,
    e.fileHash && `hash ${e.fileHash.slice(0, 12)}…`
  ];
  return parts.filter((p): p is string => !!p).join(' · ');
}

export function formatBytes(bytes: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${unit === 0 ? value : value.toFixed(1)} ${units[unit]}`;
}

/** "host.name=fin-ws-042, user.name=—" for a group. */
export function groupLabel(keys: Record<string, string | null>): string {
  const entries = Object.entries(keys);
  return entries.length ? entries.map(([k, v]) => `${k}=${v ?? '—'}`).join(', ') : 'all events';
}

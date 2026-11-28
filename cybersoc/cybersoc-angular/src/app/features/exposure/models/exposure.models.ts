/** Mirrors com.cybersoc.exposure.ExposureDtos. */
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type ExposureKind = 'VULNERABILITY' | 'MISCONFIGURATION' | 'EXPOSED_SERVICE';
export type ExposureStatus = 'OPEN' | 'IN_REMEDIATION' | 'REMEDIATED' | 'RISK_ACCEPTED' | 'FALSE_POSITIVE';
export type ExposureAction = 'START_REMEDIATION' | 'REMEDIATE' | 'ACCEPT_RISK' | 'MARK_FALSE_POSITIVE' | 'REOPEN' | 'ASSIGN' | 'COMMENT';

export const SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
export const EXPOSURE_STATUSES: ExposureStatus[] = ['OPEN', 'IN_REMEDIATION', 'REMEDIATED', 'RISK_ACCEPTED', 'FALSE_POSITIVE'];
export const EXPOSURE_KINDS: ExposureKind[] = ['VULNERABILITY', 'MISCONFIGURATION', 'EXPOSED_SERVICE'];
export const LIVE_STATUSES: ExposureStatus[] = ['OPEN', 'IN_REMEDIATION'];

export interface ExposureSummary {
  id: string;
  reference: string;
  assetId: string;
  assetReference: string;
  hostname: string;
  assetCriticality: string;
  kind: ExposureKind;
  vulnerabilityId: string | null;
  externalId: string | null;
  title: string;
  severity: Severity;
  port: number | null;
  status: ExposureStatus;
  riskScore: number;
  assigneeId: string | null;
  assigneeName: string | null;
  dueAt: string;
  overdue: boolean;
  firstSeenAt: string;
  lastSeenAt: string;
  acceptedUntil: string | null;
}

export interface Vulnerability {
  id: string;
  externalId: string;
  title: string;
  description: string | null;
  cvssScore: number | null;
  severity: Severity;
  knownExploited: boolean;
  affectedProduct: string | null;
  affectedTypes: string[];
  remediation: string | null;
  publishedOn: string | null;
  openExposures: number;
  affectedAssets: number;
  version: number;
}

export interface ExposureDetail {
  summary: ExposureSummary;
  details: string | null;
  source: 'MANUAL' | 'SIMULATED_SCAN';
  riskFactors: { label: string; effect: string }[];
  resolutionNote: string | null;
  resolvedAt: string | null;
  acceptedByName: string | null;
  acceptanceReason: string | null;
  createdByName: string | null;
  createdAt: string;
  updatedAt: string;
  version: number;
  vulnerability: Vulnerability | null;
  allowedActions: ExposureAction[];
}

export interface ExposureEvent {
  id: string;
  type: string;
  actorName: string | null;
  fromValue: string | null;
  toValue: string | null;
  note: string | null;
  createdAt: string;
}

export interface ScanSummary {
  id: string;
  reference: string;
  assetId: string | null;
  hostname: string | null;
  simulated: boolean;
  startedByName: string | null;
  startedAt: string;
  assetsScanned: number;
  newFindings: number;
  seenAgain: number;
}

export interface ExposureDashboard {
  openBySeverity: Record<Severity, number>;
  open: number;
  inRemediation: number;
  overdue: number;
  riskAccepted: number;
  acceptancesExpiringSoon: number;
  remediatedLast30Days: number;
  meanDaysToRemediate: number | null;
  trend: { week: string; opened: number; remediated: number }[];
  riskiestAssets: { id: string; reference: string; hostname: string; criticality: string; riskScore: number; internetFacing: boolean }[];
  topVulnerabilities: { label: string; value: number }[];
  recentScans: ScanSummary[];
}

export interface ExposureQuery {
  q: string;
  status: ExposureStatus[];
  severity: Severity[];
  kind: ExposureKind | '';
  assignee: '' | 'me' | 'unassigned';
  overdue: boolean;
  assetId: string;
  sort: 'riskScore' | 'dueAt' | 'severity' | 'firstSeenAt' | 'reference';
  page: number;
  size: number;
}

export const DEFAULT_EXPOSURE_QUERY: ExposureQuery = {
  q: '', status: LIVE_STATUSES, severity: [], kind: '', assignee: '', overdue: false, assetId: '', sort: 'riskScore', page: 0, size: 25
};

const SORTS: ExposureQuery['sort'][] = ['riskScore', 'dueAt', 'severity', 'firstSeenAt', 'reference'];

export function parseExposureQuery(get: (key: string) => string | null): ExposureQuery {
  const list = <T extends string>(key: string, allowed: readonly T[], fallback: T[]): T[] => {
    const raw = get(key);
    return raw === null ? fallback : raw.split(',').filter((v): v is T => (allowed as readonly string[]).includes(v));
  };
  const kind = get('kind') as ExposureKind;
  const assignee = get('assignee');
  const sort = get('sort') as ExposureQuery['sort'];
  const page = Number(get('page'));
  return {
    q: get('q') ?? '',
    status: list('status', EXPOSURE_STATUSES, LIVE_STATUSES),
    severity: list('severity', SEVERITIES, []),
    kind: EXPOSURE_KINDS.includes(kind) ? kind : '',
    assignee: assignee === 'me' || assignee === 'unassigned' ? assignee : '',
    overdue: get('overdue') === 'true',
    assetId: get('assetId') ?? '',
    sort: SORTS.includes(sort) ? sort : 'riskScore',
    page: Number.isInteger(page) && page > 0 ? page : 0,
    size: 25
  };
}

/** Latest date a risk can be accepted until (90 days for critical exposures, one year otherwise), as yyyy-mm-dd. */
export function maxAcceptanceDate(severity: Severity, now = new Date()): string {
  const days = severity === 'CRITICAL' ? 90 : 365;
  return new Date(now.getTime() + days * 86_400_000).toISOString().slice(0, 10);
}

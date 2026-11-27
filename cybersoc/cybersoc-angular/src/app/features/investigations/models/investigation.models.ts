/** Mirrors com.cybersoc.investigation.InvestigationDtos on the backend. */

export const PRIORITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const;
export type Priority = typeof PRIORITIES[number];

export const INVESTIGATION_STATUSES = ['OPEN', 'ACTIVE', 'ON_HOLD', 'CONCLUDED'] as const;
export type InvestigationStatus = typeof INVESTIGATION_STATUSES[number];

export const VERDICTS = ['MALICIOUS', 'SUSPICIOUS', 'BENIGN', 'INCONCLUSIVE'] as const;
export type Verdict = typeof VERDICTS[number];

export const OBSERVABLE_TYPES = [
  'IP_ADDRESS', 'DOMAIN', 'URL', 'FILE_HASH', 'EMAIL_ADDRESS', 'HOSTNAME', 'USER_ACCOUNT'
] as const;
export type ObservableType = typeof OBSERVABLE_TYPES[number];

export const RELATIONS = [
  'COMMUNICATED_WITH', 'RESOLVES_TO', 'HOSTS', 'DOWNLOADED', 'EXECUTED', 'LOGGED_INTO', 'SENT_EMAIL_TO', 'OWNS',
  'RELATED_TO'
] as const;
export type Relation = typeof RELATIONS[number];

export const INVESTIGATION_EVIDENCE_KINDS = [
  'LOG_EXCERPT', 'FILE_REFERENCE', 'SCREENSHOT_REFERENCE', 'PCAP_REFERENCE', 'MEMORY_DUMP_REFERENCE', 'QUERY_RESULT',
  'OTHER'
] as const;
export type InvestigationEvidenceKind = typeof INVESTIGATION_EVIDENCE_KINDS[number];

export interface InvestigationSummary {
  id: string;
  reference: string;
  title: string;
  status: InvestigationStatus;
  priority: Priority;
  verdict: Verdict | null;
  ownerId: string | null;
  ownerName: string | null;
  alertCount: number;
  incidentCount: number;
  observableCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface InvestigationCapabilities {
  manage: boolean;
  /** May turn observables into threat-intel indicators (needs intel.manage too). */
  promote: boolean;
}

export interface InvestigationDetail extends InvestigationSummary {
  hypothesis: string | null;
  conclusion: string | null;
  createdById: string | null;
  createdByName: string | null;
  concludedAt: string | null;
  version: number;
  relationshipCount: number;
  evidenceCount: number;
  noteCount: number;
  indicatorCount: number;
  allowedTransitions: InvestigationStatus[];
  capabilities: InvestigationCapabilities;
}

/** A linked alert or incident (same shape for both). */
export interface LinkedRecord {
  id: string;
  reference: string;
  title: string;
  severity: Priority;
  status: string;
  linkedByName: string | null;
  linkedAt: string;
}

export interface ObservableItem {
  id: string;
  type: ObservableType;
  value: string;
  note: string | null;
  addedByName: string | null;
  addedAt: string;
  relationshipCount: number;
  /** The threat-intel indicator with the same type and value, if one exists. */
  indicatorId: string | null;
  indicatorReputation: number | null;
  indicatorVerdict: string | null;
}

/** Types that can become threat-intel indicators. */
export const INDICATOR_CAPABLE: readonly ObservableType[] = ['IP_ADDRESS', 'DOMAIN', 'URL', 'FILE_HASH'];

export interface LinkedIndicator {
  id: string;
  type: ObservableType;
  value: string;
  reputation: number;
  verdict: string;
  status: string;
  tlp: string;
  linkedByName: string | null;
  linkedAt: string;
}

export interface Promotion {
  indicatorId: string;
  value: string;
  created: boolean;
}

export interface Relationship {
  id: string;
  sourceId: string;
  sourceType: ObservableType;
  sourceValue: string;
  relation: Relation;
  targetId: string;
  targetType: ObservableType;
  targetValue: string;
  note: string | null;
  createdByName: string | null;
  createdAt: string;
}

export interface InvestigationEvidence {
  id: string;
  kind: InvestigationEvidenceKind;
  label: string;
  value: string;
  sha256: string | null;
  collectedByName: string | null;
  collectedAt: string;
}

export interface InvestigationNote {
  id: string;
  body: string;
  authorId: string;
  authorName: string | null;
  createdAt: string;
}

export interface InvestigationTimelineEntry {
  id: string;
  type: string;
  actorId: string | null;
  actorName: string | null;
  summary: string;
  details: Record<string, unknown>;
  createdAt: string;
}

export interface InvestigationQuery {
  q: string;
  status: InvestigationStatus[];
  priority: Priority[];
  verdict: Verdict[];
  owner: string;
  sort: 'createdAt' | 'updatedAt' | 'priority' | 'status' | 'reference' | 'title';
  direction: 'asc' | 'desc';
  page: number;
  size: number;
}

export const DEFAULT_INVESTIGATION_QUERY: InvestigationQuery = {
  q: '',
  status: ['OPEN', 'ACTIVE', 'ON_HOLD'],
  priority: [],
  verdict: [],
  owner: '',
  sort: 'updatedAt',
  direction: 'desc',
  page: 0,
  size: 25
};

export interface CreateInvestigationRequest {
  title: string;
  hypothesis: string | null;
  priority: Priority;
  ownerId: string | null;
  alertIds: string[];
  incidentIds: string[];
}

/** Placeholder text per observable type, so analysts see the expected format. */
export const OBSERVABLE_HINTS: Record<ObservableType, string> = {
  IP_ADDRESS: '203.0.113.7 or 2001:db8::1',
  DOMAIN: 'login.example.com (defanged [.] is fine)',
  URL: 'https://example.com/path',
  FILE_HASH: 'MD5, SHA-1 or SHA-256',
  EMAIL_ADDRESS: 'user@example.com',
  HOSTNAME: 'fin-ws-042',
  USER_ACCOUNT: 'corp\\j.doe'
};

/** Mirrors com.cybersoc.incident.IncidentDtos on the backend. */

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const;
export type Severity = typeof SEVERITIES[number];

export const INCIDENT_STATUSES = [
  'OPEN', 'INVESTIGATING', 'CONTAINED', 'ERADICATED', 'RECOVERED', 'IN_REVIEW', 'CLOSED'
] as const;
export type IncidentStatus = typeof INCIDENT_STATUSES[number];

export const CATEGORIES = [
  'MALWARE', 'PHISHING', 'UNAUTHORIZED_ACCESS', 'DATA_EXFILTRATION', 'DENIAL_OF_SERVICE', 'INSIDER_THREAT',
  'POLICY_VIOLATION', 'OTHER', 'UNCLASSIFIED'
] as const;
export type Category = typeof CATEGORIES[number];

export const TASK_STATUSES = ['OPEN', 'IN_PROGRESS', 'DONE', 'CANCELLED'] as const;
export type TaskStatus = typeof TASK_STATUSES[number];

export const EVIDENCE_KINDS = [
  'IP_ADDRESS', 'DOMAIN', 'URL', 'FILE_HASH', 'EMAIL', 'LOG_EXCERPT', 'FILE_REFERENCE', 'OTHER'
] as const;
export type EvidenceKind = typeof EVIDENCE_KINDS[number];

export const CONTAINMENT_TYPES = [
  'ISOLATE_HOST', 'DISABLE_ACCOUNT', 'RESET_CREDENTIALS', 'BLOCK_IP', 'BLOCK_DOMAIN', 'QUARANTINE_FILE'
] as const;
export type ContainmentType = typeof CONTAINMENT_TYPES[number];
export type ContainmentStatus = 'PENDING_APPROVAL' | 'APPROVED' | 'REJECTED' | 'EXECUTED' | 'CANCELLED';

export interface IncidentSummary {
  id: string;
  reference: string;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  category: Category;
  assigneeId: string | null;
  assigneeName: string | null;
  slaDueAt: string | null;
  slaBreached: boolean;
  alertCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface IncidentCapabilities {
  update: boolean;
  contain: boolean;
  approveContainment: boolean;
}

export interface IncidentDetail extends IncidentSummary {
  description: string | null;
  createdById: string | null;
  createdByName: string | null;
  resolutionSummary: string | null;
  resolvedAt: string | null;
  closedAt: string | null;
  version: number;
  openTaskCount: number;
  evidenceCount: number;
  outstandingContainmentCount: number;
  allowedTransitions: IncidentStatus[];
  capabilities: IncidentCapabilities;
}

/** The alert columns the incident workspace shows (same JSON as the alert queue's AlertSummary). */
export interface LinkedAlert {
  id: string;
  reference: string;
  title: string;
  severity: Severity;
  status: string;
  assigneeName: string | null;
  detectedAt: string;
}

export interface IncidentTask {
  id: string;
  title: string;
  description: string | null;
  status: TaskStatus;
  assigneeId: string | null;
  assigneeName: string | null;
  dueAt: string | null;
  completedAt: string | null;
  createdByName: string | null;
  createdAt: string;
  version: number;
}

export interface EvidenceItem {
  id: string;
  kind: EvidenceKind;
  label: string;
  value: string;
  sha256: string | null;
  collectedById: string | null;
  collectedByName: string | null;
  collectedAt: string;
}

export interface TimelineEntry {
  id: string;
  type: string;
  actorId: string | null;
  actorName: string | null;
  summary: string;
  details: Record<string, unknown>;
  createdAt: string;
}

export interface ContainmentAction {
  id: string;
  actionType: ContainmentType;
  target: string;
  reason: string;
  status: ContainmentStatus;
  requestedById: string;
  requestedByName: string | null;
  requestedAt: string;
  decidedById: string | null;
  decidedByName: string | null;
  decidedAt: string | null;
  decisionNote: string | null;
  executedByName: string | null;
  executedAt: string | null;
  executionResult: string | null;
  simulated: boolean;
  version: number;
}

export interface IncidentQuery {
  q: string;
  status: IncidentStatus[];
  severity: Severity[];
  category: Category[];
  assignee: string;
  sort: 'createdAt' | 'updatedAt' | 'severity' | 'status' | 'slaDueAt' | 'reference' | 'title';
  direction: 'asc' | 'desc';
  page: number;
  size: number;
}

export const DEFAULT_INCIDENT_QUERY: IncidentQuery = {
  q: '',
  status: ['OPEN', 'INVESTIGATING', 'CONTAINED', 'ERADICATED', 'RECOVERED', 'IN_REVIEW'],
  severity: [],
  category: [],
  assignee: '',
  sort: 'createdAt',
  direction: 'desc',
  page: 0,
  size: 25
};

export interface CreateIncidentRequest {
  title: string;
  description: string;
  severity: Severity;
  category: Category;
  assigneeId: string | null;
  alertIds: string[];
}

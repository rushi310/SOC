/** Mirrors com.cybersoc.alert.AlertDtos on the backend. */

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const;
export type Severity = typeof SEVERITIES[number];

export const ALERT_STATUSES = ['NEW', 'IN_PROGRESS', 'ESCALATED', 'CLOSED'] as const;
export type AlertStatus = typeof ALERT_STATUSES[number];

export const DISPOSITIONS = ['TRUE_POSITIVE', 'BENIGN_POSITIVE', 'FALSE_POSITIVE', 'DUPLICATE', 'UNDETERMINED'] as const;
export type AlertDisposition = typeof DISPOSITIONS[number];

export type AlertAction = 'ASSIGN' | 'START' | 'ESCALATE' | 'CLOSE' | 'REOPEN' | 'COMMENT';

export type AlertEventType =
  | 'STATUS_CHANGED'
  | 'ASSIGNED'
  | 'UNASSIGNED'
  | 'COMMENT'
  | 'LINKED_TO_INCIDENT'
  | 'UNLINKED_FROM_INCIDENT';

export interface AlertSummary {
  id: string;
  reference: string;
  title: string;
  severity: Severity;
  status: AlertStatus;
  source: string;
  sourceIp: string | null;
  destinationIp: string | null;
  riskScore: number;
  assigneeId: string | null;
  assigneeName: string | null;
  incidentId: string | null;
  incidentReference: string | null;
  detectedAt: string;
}

export interface AlertDetail extends AlertSummary {
  description: string | null;
  integrationName: string | null;
  disposition: AlertDisposition | null;
  resolutionNote: string | null;
  occurredAt: string | null;
  closedAt: string | null;
  updatedAt: string;
  version: number;
  allowedActions: AlertAction[];
}

export interface AlertEvent {
  id: string;
  type: AlertEventType;
  actorId: string | null;
  actorName: string | null;
  fromValue: string | null;
  toValue: string | null;
  note: string | null;
  createdAt: string;
}

export type SortDirection = 'asc' | 'desc';
export type AlertSortField = 'detectedAt' | 'severity' | 'status' | 'riskScore' | 'reference' | 'title';

/** Query state of the alert queue. It is also mirrored in the page URL. */
export interface AlertQuery {
  q: string;
  severity: Severity[];
  status: AlertStatus[];
  /** 'me', 'unassigned', a user id, or '' for anyone. */
  assignee: string;
  sort: AlertSortField;
  direction: SortDirection;
  page: number;
  size: number;
}

export const DEFAULT_ALERT_QUERY: AlertQuery = {
  q: '',
  severity: [],
  status: ['NEW', 'IN_PROGRESS', 'ESCALATED'],
  assignee: '',
  sort: 'detectedAt',
  direction: 'desc',
  page: 0,
  size: 25
};

/** Threat intelligence relevant to an alert (GET /intel/alerts/{id}/indicators). */
export interface AlertIndicator {
  id: string;
  type: string;
  value: string;
  reputation: number;
  verdict: string;
  status: string;
  tlp: string;
  match: 'LINKED' | 'SOURCE_IP' | 'DESTINATION_IP';
}

import { AlertGroup, SeverityLevel, TechniqueRef } from '../../../shared/telemetry/telemetry.models';

/** Mirrors com.cybersoc.detection.DetectionDtos on the backend. */

export const RULE_STATUSES = ['DRAFT', 'ACTIVE', 'DISABLED', 'DEPRECATED'] as const;
export type RuleStatus = typeof RULE_STATUSES[number];

export type RuleAction = 'DEPLOY' | 'ENABLE' | 'DISABLE' | 'DEPRECATE';

export interface RuleSummary {
  id: string;
  reference: string;
  name: string;
  status: RuleStatus;
  severity: SeverityLevel;
  latestVersion: number;
  deployedVersion: number | null;
  pendingChanges: boolean;
  techniqueIds: string[];
  ownerName: string | null;
  latestVersionPassed: boolean | null;
  alertsLast7Days: number;
  lastAlertAt: string | null;
  updatedAt: string;
}

export interface Definition {
  versionNo: number;
  query: string;
  groupBy: string[];
  threshold: number;
  windowMinutes: number;
  severity: SeverityLevel;
  changeNote: string | null;
  createdByName: string | null;
  createdAt: string;
}

export interface RuleDetail {
  id: string;
  reference: string;
  name: string;
  description: string | null;
  status: RuleStatus;
  latestVersion: number;
  deployedVersion: number | null;
  pendingChanges: boolean;
  latest: Definition;
  deployed: Definition | null;
  techniques: TechniqueRef[];
  ownerName: string | null;
  createdByName: string | null;
  deployedByName: string | null;
  deployedAt: string | null;
  lastEvaluatedAt: string | null;
  testCaseCount: number;
  latestVersionPassed: boolean | null;
  deployBlockedReason: string | null;
  alertsLast7Days: number;
  createdAt: string;
  updatedAt: string;
  version: number;
  allowedActions: RuleAction[];
  capabilities: { manage: boolean; deploy: boolean };
}

export interface DefinitionRequest {
  query: string;
  groupBy: string[];
  threshold: number;
  windowMinutes: number;
  severity: SeverityLevel;
}

export interface CreateRuleRequest {
  name: string;
  description: string | null;
  definition: DefinitionRequest;
  techniqueIds: string[];
}

export interface VersionResponse {
  definition: Definition;
  deployed: boolean;
  testPassed: boolean | null;
  testedAt: string | null;
}

export interface TestCase {
  id: string;
  name: string;
  event: Record<string, string>;
  expectMatch: boolean;
  createdByName: string | null;
  createdAt: string;
}

export interface CaseResult {
  caseId: string;
  name: string;
  expectMatch: boolean;
  matched: boolean;
  passed: boolean;
}

export interface TestRun {
  id: string;
  versionNo: number;
  passed: boolean;
  casesTotal: number;
  casesPassed: number;
  cases: CaseResult[];
  backtestFrom: string;
  backtestTo: string;
  backtestMatches: number;
  backtestAlerts: number;
  samples: AlertGroup[];
  runByName: string | null;
  createdAt: string;
}

export interface RuleAlert {
  alertId: string;
  reference: string;
  title: string;
  severity: SeverityLevel;
  status: string;
  versionNo: number;
  groupKey: string;
  eventCount: number;
  firstEventAt: string;
  lastEventAt: string;
  createdAt: string;
}

export interface RuleTimelineEntry {
  id: string;
  type: string;
  actorId: string | null;
  actorName: string | null;
  summary: string;
  details: Record<string, unknown>;
  createdAt: string;
}

export interface RuleQuery {
  q: string;
  status: RuleStatus[];
  severity: SeverityLevel[];
  technique: string;
  sort: 'updatedAt' | 'name' | 'reference' | 'severity' | 'status';
  direction: 'asc' | 'desc';
  page: number;
  size: number;
}

export const DEFAULT_RULE_QUERY: RuleQuery = {
  q: '', status: [], severity: [], technique: '', sort: 'updatedAt', direction: 'desc', page: 0, size: 25
};

// ---- coverage ---------------------------------------------------------------------

export interface RuleRef {
  id: string;
  reference: string;
  name: string;
  status: RuleStatus;
}

export interface TechniqueCoverage {
  id: string;
  name: string;
  parentId: string | null;
  activeRules: number;
  otherRules: number;
  rules: RuleRef[];
}

export interface TacticCoverage {
  id: string;
  name: string;
  techniques: number;
  covered: number;
  items: TechniqueCoverage[];
}

export interface Coverage {
  tactics: TacticCoverage[];
  summary: { techniques: number; covered: number; coveredPercent: number; planned: number; activeRules: number; rules: number };
}

/** Coverage level of one matrix cell. */
export function coverageLevel(t: TechniqueCoverage): 'covered' | 'planned' | 'none' {
  return t.activeRules > 0 ? 'covered' : t.otherRules > 0 ? 'planned' : 'none';
}

/** Readable labels of the lifecycle actions. */
export function actionLabel(action: RuleAction, rule: Pick<RuleDetail, 'latestVersion'>): string {
  switch (action) {
    case 'DEPLOY': return `Deploy version ${rule.latestVersion}`;
    case 'ENABLE': return 'Enable';
    case 'DISABLE': return 'Disable';
    case 'DEPRECATE': return 'Deprecate';
  }
}

/**
 * Parses test-case lines of the form `field = value` (one per line; blank lines and `#` comments ignored) into an
 * event. Returns the problem line on a syntax error; the server validates field names and value types.
 */
export function parseEventLines(text: string): { event: Record<string, string> } | { error: string } {
  const event: Record<string, string> = {};
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const eq = line.indexOf('=');
    if (eq <= 0) {
      return { error: `Line ${i + 1}: write "field = value".` };
    }
    const field = line.slice(0, eq).trim().toLowerCase();
    let value = line.slice(eq + 1).trim();
    if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
      value = value.slice(1, -1);
    }
    if (!value) {
      return { error: `Line ${i + 1}: ${field} has no value.` };
    }
    event[field] = value;
  }
  return Object.keys(event).length ? { event } : { error: 'Add at least one "field = value" line.' };
}

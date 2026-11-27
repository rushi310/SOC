import { EventRow, GroupRow, SeverityLevel, TechniqueRef } from '../../../shared/telemetry/telemetry.models';

/** Mirrors com.cybersoc.hunting.HuntDtos on the backend. */

export const HUNT_STATUSES = ['ACTIVE', 'CONCLUDED'] as const;
export type HuntStatus = typeof HUNT_STATUSES[number];

export const OUTCOMES = ['THREAT_FOUND', 'NO_FINDINGS', 'INCONCLUSIVE'] as const;
export type Outcome = typeof OUTCOMES[number];

export interface HuntSummary {
  id: string;
  reference: string;
  title: string;
  status: HuntStatus;
  outcome: Outcome | null;
  ownerName: string | null;
  techniqueIds: string[];
  runCount: number;
  lastRunAt: string | null;
  lastMatchCount: number | null;
  alertCount: number;
  investigationCount: number;
  ruleCount: number;
  updatedAt: string;
}

export interface HuntDetail {
  id: string;
  reference: string;
  title: string;
  hypothesis: string | null;
  query: string;
  status: HuntStatus;
  outcome: Outcome | null;
  conclusion: string | null;
  ownerName: string | null;
  createdByName: string | null;
  techniques: TechniqueRef[];
  runCount: number;
  lastRunAt: string | null;
  lastMatchCount: number | null;
  alertCount: number;
  investigationCount: number;
  ruleCount: number;
  concludedAt: string | null;
  createdAt: string;
  updatedAt: string;
  version: number;
  /** investigate: may open/link investigations; promote: may turn the hunt into a detection rule. */
  capabilities: { manage: boolean; investigate: boolean; promote: boolean };
}

export interface RunSummary {
  id: string;
  query: string;
  from: string;
  to: string;
  matchCount: number;
  aggregated: boolean;
  truncated: boolean;
  durationMs: number;
  runByName: string | null;
  createdAt: string;
}

/** A stored run with its result snapshot; all data SIMULATED. */
export interface RunDetail {
  run: RunSummary;
  groupBy: string[];
  events: EventRow[];
  groups: GroupRow[];
  simulated: boolean;
}

export interface HuntAlert {
  alertId: string;
  reference: string;
  title: string;
  severity: SeverityLevel;
  status: string;
  origin: 'RAISED' | 'LINKED';
  eventId: string | null;
  linkedByName: string | null;
  linkedAt: string;
}

export interface HuntInvestigation {
  investigationId: string;
  reference: string;
  title: string;
  status: string;
  verdict: string | null;
  linkedByName: string | null;
  linkedAt: string;
}

export interface HuntRule {
  ruleId: string;
  reference: string;
  name: string;
  status: string;
  createdByName: string | null;
  createdAt: string;
}

export interface Created {
  id: string;
  reference: string;
}

export interface HuntTimelineEntry {
  id: string;
  type: string;
  actorId: string | null;
  actorName: string | null;
  summary: string;
  details: Record<string, unknown>;
  createdAt: string;
}

export interface CreateHuntRequest {
  title: string;
  hypothesis: string | null;
  query: string;
  techniqueIds: string[];
}

export interface HuntQuery {
  q: string;
  status: HuntStatus[];
  outcome: Outcome[];
  sort: 'updatedAt' | 'createdAt' | 'lastRunAt' | 'reference' | 'title';
  direction: 'asc' | 'desc';
  page: number;
  size: number;
}

export const DEFAULT_HUNT_QUERY: HuntQuery = {
  q: '', status: ['ACTIVE'], outcome: [], sort: 'updatedAt', direction: 'desc', page: 0, size: 25
};

// ---- dashboard ---------------------------------------------------------------------

export interface DayCount {
  day: string;
  count: number;
}

export interface Dashboard {
  hunts: { active: number; concluded: number; threatFound: number };
  runsLast7Days: number;
  alertsRaised: number;
  investigationsLinked: number;
  runsByDay: DayCount[];
  telemetryLast24h: Record<string, number>;
  telemetryByDay: DayCount[];
  recentRuns: { huntId: string; reference: string; title: string; matchCount: number; runByName: string | null; createdAt: string }[];
  techniques: { id: string; name: string; hunts: number; activeRules: number }[];
  simulated: boolean;
}

/** Bar heights (0–100 %) relative to the largest value. */
export function barHeights(values: number[]): number[] {
  const max = Math.max(0, ...values);
  return values.map((v) => (max === 0 || v <= 0 ? 0 : Math.max(2, Math.round((v / max) * 100))));
}

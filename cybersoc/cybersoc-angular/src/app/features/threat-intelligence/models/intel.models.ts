/** Mirrors com.cybersoc.intel.IntelDtos on the backend. */

export const INDICATOR_TYPES = ['IP_ADDRESS', 'DOMAIN', 'URL', 'FILE_HASH'] as const;
export type IndicatorType = typeof INDICATOR_TYPES[number];

export const INDICATOR_STATUSES = ['ACTIVE', 'EXPIRED', 'REVOKED'] as const;
export type IndicatorStatus = typeof INDICATOR_STATUSES[number];

export const TLPS = ['CLEAR', 'GREEN', 'AMBER', 'RED'] as const;
export type Tlp = typeof TLPS[number];

export const INTEL_VERDICTS = ['MALICIOUS', 'SUSPICIOUS', 'BENIGN', 'UNKNOWN'] as const;
export type IntelVerdict = typeof INTEL_VERDICTS[number];

export type ScoreSource = 'NONE' | 'ANALYST' | 'ENRICHMENT';
export type AlertMatch = 'LINKED' | 'SOURCE_IP' | 'DESTINATION_IP';

export const MOTIVATIONS = ['FINANCIAL', 'ESPIONAGE', 'HACKTIVISM', 'DESTRUCTION', 'UNKNOWN'] as const;
export type Motivation = typeof MOTIVATIONS[number];

export const SOPHISTICATIONS = ['LOW', 'MEDIUM', 'HIGH', 'ADVANCED', 'UNKNOWN'] as const;
export type Sophistication = typeof SOPHISTICATIONS[number];

export const CAMPAIGN_STATUSES = ['ACTIVE', 'DORMANT', 'CONCLUDED'] as const;
export type CampaignStatus = typeof CAMPAIGN_STATUSES[number];

export type ReportStatus = 'DRAFT' | 'PUBLISHED';

export interface IntelCapabilities {
  manage: boolean;
}

export interface IndicatorSummary {
  id: string;
  type: IndicatorType;
  value: string;
  hashAlgorithm: 'MD5' | 'SHA1' | 'SHA256' | null;
  reputation: number;
  confidence: number;
  scoreSource: ScoreSource;
  verdict: IntelVerdict;
  status: IndicatorStatus;
  expired: boolean;
  tlp: Tlp;
  source: string;
  tags: string[];
  actorId: string | null;
  actorName: string | null;
  campaignId: string | null;
  campaignName: string | null;
  alertCount: number;
  investigationCount: number;
  lastEnrichedAt: string | null;
  updatedAt: string;
}

export interface IndicatorDetail extends IndicatorSummary {
  description: string | null;
  firstSeen: string | null;
  lastSeen: string | null;
  expiresAt: string | null;
  createdByName: string | null;
  createdAt: string;
  version: number;
  capabilities: IntelCapabilities;
}

export interface EnrichmentResult {
  id: string;
  provider: string;
  verdict: IntelVerdict;
  score: number | null;
  summary: string;
  details: Record<string, unknown>;
  simulated: boolean;
  requestedByName: string | null;
  createdAt: string;
}

export interface EnrichmentRun {
  indicator: IndicatorDetail;
  results: EnrichmentResult[];
  scoreApplied: boolean;
}

export interface ProviderInfo {
  name: string;
  types: IndicatorType[];
  weight: number;
  simulated: boolean;
}

export interface IndicatorAlert {
  id: string;
  reference: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  status: string;
  sourceIp: string | null;
  destinationIp: string | null;
  detectedAt: string;
  match: AlertMatch;
  linkedByName: string | null;
  linkedAt: string | null;
}

export interface IndicatorInvestigation {
  id: string;
  reference: string;
  title: string;
  status: string;
  verdict: string | null;
  linkedAt: string;
}

export interface IndicatorReport {
  id: string;
  reference: string;
  title: string;
  status: ReportStatus;
  publishedAt: string | null;
}

export interface IndicatorQuery {
  q: string;
  type: IndicatorType[];
  status: IndicatorStatus[];
  verdict: IntelVerdict[];
  tlp: Tlp[];
  sort: 'updatedAt' | 'reputation' | 'confidence' | 'value' | 'type' | 'lastEnrichedAt';
  direction: 'asc' | 'desc';
  page: number;
  size: number;
}

export const DEFAULT_INDICATOR_QUERY: IndicatorQuery = {
  q: '', type: [], status: ['ACTIVE'], verdict: [], tlp: [], sort: 'updatedAt', direction: 'desc', page: 0, size: 25
};

export interface CreateIndicatorRequest {
  type: IndicatorType;
  value: string;
  tlp: Tlp;
  description: string | null;
  tags: string[];
  actorId: string | null;
  campaignId: string | null;
  reputation: number | null;
  confidence: number | null;
  expiresAt: string | null;
}

export interface UpdateIndicatorRequest {
  tlp: Tlp;
  description: string | null;
  tags: string[];
  actorId: string | null;
  campaignId: string | null;
  expiresAt: string | null;
}

export interface ActorSummary {
  id: string;
  name: string;
  aliases: string[];
  motivation: Motivation;
  sophistication: Sophistication;
  firstSeen: string | null;
  lastSeen: string | null;
  campaignCount: number;
  indicatorCount: number;
  updatedAt: string;
}

export interface ActorDetail extends ActorSummary {
  description: string | null;
  createdByName: string | null;
  createdAt: string;
  version: number;
  capabilities: IntelCapabilities;
}

export interface ActorRequest {
  name: string;
  aliases: string[];
  motivation: Motivation;
  sophistication: Sophistication;
  description: string | null;
  firstSeen: string | null;
  lastSeen: string | null;
}

export interface CampaignSummary {
  id: string;
  name: string;
  actorId: string | null;
  actorName: string | null;
  status: CampaignStatus;
  firstSeen: string | null;
  lastSeen: string | null;
  indicatorCount: number;
  updatedAt: string;
}

export interface CampaignDetail extends CampaignSummary {
  objective: string | null;
  description: string | null;
  createdByName: string | null;
  createdAt: string;
  version: number;
  capabilities: IntelCapabilities;
}

export interface CampaignRequest {
  name: string;
  actorId: string | null;
  status: CampaignStatus;
  objective: string | null;
  description: string | null;
  firstSeen: string | null;
  lastSeen: string | null;
}

export interface ReportSummary {
  id: string;
  reference: string;
  title: string;
  tlp: Tlp;
  status: ReportStatus;
  actorName: string | null;
  campaignName: string | null;
  authorName: string | null;
  indicatorCount: number;
  publishedAt: string | null;
  updatedAt: string;
}

export interface ReportDetail extends ReportSummary {
  summary: string | null;
  body: string | null;
  actorId: string | null;
  campaignId: string | null;
  createdAt: string;
  version: number;
  capabilities: IntelCapabilities;
}

export interface ReportRequest {
  title: string;
  summary: string | null;
  body: string | null;
  tlp: Tlp;
  actorId: string | null;
  campaignId: string | null;
}

/** Splits "a, b,  c" into trimmed, non-empty, unique values. */
export function splitList(text: string): string[] {
  return Array.from(new Set(text.split(',').map((v) => v.trim()).filter((v) => v.length > 0)));
}

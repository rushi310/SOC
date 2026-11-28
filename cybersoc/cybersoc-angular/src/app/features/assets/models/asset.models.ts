/** Mirrors com.cybersoc.asset.AssetDtos. */
export type AssetType = 'ENDPOINT' | 'SERVER' | 'CLOUD' | 'NETWORK' | 'IDENTITY' | 'APPLICATION';
export type Criticality = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type Environment = 'PRODUCTION' | 'STAGING' | 'DEVELOPMENT' | 'CORPORATE';
export type DataClassification = 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED';
export type AssetStatus = 'ACTIVE' | 'RETIRED';
export type LinkTargetType = 'ALERT' | 'INCIDENT' | 'INVESTIGATION';
export type DiscoverySource = 'SIM_NETWORK_SCAN' | 'SIM_CLOUD_INVENTORY' | 'SIM_EDR_INVENTORY';

export const ASSET_TYPES: AssetType[] = ['ENDPOINT', 'SERVER', 'CLOUD', 'NETWORK', 'IDENTITY', 'APPLICATION'];
export const CRITICALITIES: Criticality[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
export const ENVIRONMENTS: Environment[] = ['PRODUCTION', 'STAGING', 'DEVELOPMENT', 'CORPORATE'];
export const CLASSIFICATIONS: DataClassification[] = ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED'];
export const DISCOVERY_SOURCES: { value: DiscoverySource; label: string; hint: string }[] = [
  { value: 'SIM_NETWORK_SCAN', label: 'Network scan (simulated)', hint: 'Private IPv4 range, e.g. 10.20.1.0/24' },
  { value: 'SIM_EDR_INVENTORY', label: 'EDR inventory (simulated)', hint: 'Private IPv4 range, e.g. 10.20.0.0/16' },
  { value: 'SIM_CLOUD_INVENTORY', label: 'Cloud inventory (simulated)', hint: 'Account label, e.g. prod-payments' }
];

export interface AssetSummary {
  id: string;
  reference: string;
  hostname: string;
  assetType: AssetType;
  criticality: Criticality;
  environment: Environment;
  dataClassification: DataClassification;
  ipAddress: string | null;
  operatingSystem: string | null;
  ownerId: string | null;
  ownerName: string | null;
  ownerTeam: string | null;
  internetFacing: boolean;
  tags: string[];
  status: AssetStatus;
  riskScore: number;
  lastSeenAt: string | null;
}

export interface AssetDetail {
  summary: AssetSummary;
  description: string | null;
  businessUnit: string | null;
  location: string | null;
  source: 'MANUAL' | 'DISCOVERY';
  firstSeenAt: string | null;
  retiredAt: string | null;
  createdAt: string;
  updatedAt: string;
  createdByName: string | null;
  version: number;
  capabilities: { manage: boolean };
}

export interface AssetRequest {
  hostname: string;
  assetType: AssetType;
  criticality: Criticality;
  environment: Environment;
  dataClassification: DataClassification;
  ipAddress: string | null;
  operatingSystem: string | null;
  description: string | null;
  businessUnit: string | null;
  location: string | null;
  ownerId: string | null;
  ownerTeam: string | null;
  internetFacing: boolean;
  tags: string[];
  version?: number;
}

export interface Facets {
  byType: Record<string, number>;
  byCriticality: Record<string, number>;
  byEnvironment: Record<string, number>;
  active: number;
  retired: number;
  internetFacing: number;
  unowned: number;
}

export interface AssetLink {
  id: string;
  type: LinkTargetType;
  targetId: string;
  reference: string;
  title: string;
  state: string;
  severity: string;
  origin: 'MANUAL' | 'AUTOMATIC';
  note: string | null;
  linkedByName: string | null;
  linkedAt: string;
}

export interface Suggestion {
  type: LinkTargetType;
  targetId: string;
  reference: string;
  title: string;
  state: string;
  severity: string;
  reason: string;
  at: string;
}

export interface Relations {
  links: AssetLink[];
  suggestions: Suggestion[];
}

export interface AssetEvent {
  id: string;
  type: string;
  actorName: string | null;
  details: Record<string, unknown>;
  createdAt: string;
}

export interface RiskFactor {
  label: string;
  effect: string;
}

/** GET /exposures/assets/{id}/risk (exposure module; requested only with exposures.read). */
export interface AssetRisk {
  score: number;
  factors: RiskFactor[];
  openAlerts: number;
  liveExposures: { id: string; reference: string; title: string; severity: string; status: string; riskScore: number; overdue: boolean }[];
}

export interface DiscoveryRunSummary {
  id: string;
  reference: string;
  source: DiscoverySource;
  scope: string;
  simulated: boolean;
  startedByName: string | null;
  startedAt: string;
  found: number;
  newCount: number;
  matched: number;
  pending: number;
}

export interface DiscoveryResult {
  id: string;
  hostname: string;
  ipAddress: string | null;
  assetType: AssetType;
  operatingSystem: string | null;
  outcome: 'NEW' | 'MATCHED';
  reviewStatus: 'PENDING' | 'ACCEPTED' | 'IGNORED' | 'UPDATED';
  assetId: string | null;
  assetReference: string | null;
}

export interface DiscoveryRunDetail {
  summary: DiscoveryRunSummary;
  results: DiscoveryResult[];
  canReview: boolean;
}

export interface AssetQuery {
  q: string;
  type: AssetType[];
  criticality: Criticality[];
  environment: Environment[];
  status: 'ACTIVE' | 'RETIRED' | 'ALL';
  internetFacing: '' | 'true' | 'false';
  sort: 'riskScore' | 'hostname' | 'criticality' | 'lastSeenAt' | 'reference';
  page: number;
  size: number;
}

export const DEFAULT_ASSET_QUERY: AssetQuery = {
  q: '', type: [], criticality: [], environment: [], status: 'ACTIVE', internetFacing: '', sort: 'riskScore', page: 0, size: 25
};

const SORTS: AssetQuery['sort'][] = ['riskScore', 'hostname', 'criticality', 'lastSeenAt', 'reference'];

/** Reads the inventory query from URL parameters; unknown values fall back to the defaults. */
export function parseAssetQuery(get: (key: string) => string | null): AssetQuery {
  const list = <T extends string>(key: string, allowed: readonly T[]): T[] =>
    (get(key) ?? '').split(',').filter((v): v is T => (allowed as readonly string[]).includes(v));
  const page = Number(get('page'));
  const sort = get('sort') as AssetQuery['sort'];
  const status = get('status');
  const internet = get('internetFacing');
  return {
    q: get('q') ?? '',
    type: list('type', ASSET_TYPES),
    criticality: list('criticality', CRITICALITIES),
    environment: list('environment', ENVIRONMENTS),
    status: status === 'RETIRED' || status === 'ALL' ? status : 'ACTIVE',
    internetFacing: internet === 'true' || internet === 'false' ? internet : '',
    sort: SORTS.includes(sort) ? sort : 'riskScore',
    page: Number.isInteger(page) && page > 0 ? page : 0,
    size: 25
  };
}

/** Splits a free-text tag field ("pci, web  dmz") into normalised tags. */
export function parseTags(text: string): string[] {
  return Array.from(new Set(text.split(/[\s,]+/).map((t) => t.trim().toLowerCase()).filter((t) => t.length > 0)));
}

/** Risk band used for colouring scores. */
export function riskBand(score: number): 'critical' | 'high' | 'medium' | 'low' | 'none' {
  if (score >= 80) {
    return 'critical';
  }
  if (score >= 60) {
    return 'high';
  }
  if (score >= 30) {
    return 'medium';
  }
  return score > 0 ? 'low' : 'none';
}

/** Route of a linked record inside the app. */
export function targetRoute(type: LinkTargetType, id: string): string[] {
  switch (type) {
    case 'ALERT':
      return ['/alerts', id];
    case 'INCIDENT':
      return ['/incidents', id];
    default:
      return ['/investigations', id];
  }
}

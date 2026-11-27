/** Mirrors com.cybersoc.dashboard.DashboardDtos (see documentation/API_SPEC.md). */

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export interface Kpi {
  value: number;
  previous: number;
  /** null when the previous period was 0 (no meaningful percentage). */
  changePercent: number | null;
}

export interface DashboardSummary {
  totalAlerts: Kpi;
  criticalAlerts: Kpi;
  openIncidents: number;
  incidentsOpenedLast24h: number;
  monitoredAssets: number;
  mttdMinutes: number | null;
  mttrMinutes: number | null;
  slaCompliancePercent: number | null;
  generatedAt: string;
}

export interface TrendPoint {
  /** ISO date (UTC day), e.g. 2026-11-26 */
  date: string;
  total: number;
  critical: number;
}

export interface SeverityCount {
  severity: Severity;
  count: number;
}

export interface AnalystWorkload {
  userId: string;
  displayName: string;
  openAlerts: number;
  openIncidents: number;
}

export type IntegrationStatus = 'HEALTHY' | 'DEGRADED' | 'DOWN' | 'DISABLED';

export interface IntegrationHealth {
  id: string;
  name: string;
  category: string;
  vendor: string;
  status: IntegrationStatus;
  /** true for every connector until real integrations arrive (Phase 11). */
  simulated: boolean;
  lastEventAt: string | null;
  alertsLast24h: number;
}

export interface RecentIncident {
  id: string;
  reference: string;
  title: string;
  severity: Severity;
  status: string;
  assigneeName: string | null;
  createdAt: string;
}

export interface LiveAlert {
  id: string;
  reference: string;
  title: string;
  severity: Severity;
  source: string;
  sourceIp: string | null;
  destinationIp: string | null;
  detectedAt: string;
}

export const SEVERITY_COLORS: Record<Severity, string> = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#3b82f6',
  LOW: '#22c55e'
};

export const SEVERITY_LABELS: Record<Severity, string> = {
  CRITICAL: 'Critical',
  HIGH: 'High',
  MEDIUM: 'Medium',
  LOW: 'Low'
};

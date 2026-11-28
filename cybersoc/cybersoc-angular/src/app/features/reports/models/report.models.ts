/** Mirrors com.cybersoc.report.ReportDtos. */
export type ReportType = 'ALERT_SUMMARY' | 'INCIDENT_SUMMARY' | 'EXPOSURE_SUMMARY' | 'ASSET_INVENTORY' | 'SOC_PERFORMANCE' | 'AUDIT_ACTIVITY';
export type Schedule = 'NONE' | 'DAILY' | 'WEEKLY' | 'MONTHLY';
export type WidgetView = 'METRICS' | 'CHART' | 'TABLE';
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export const SCHEDULES: Schedule[] = ['NONE', 'DAILY', 'WEEKLY', 'MONTHLY'];
export const WEEKDAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];
export const SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
export const WIDGET_VIEWS: WidgetView[] = ['METRICS', 'CHART', 'TABLE'];

export interface ReportTypeView {
  type: ReportType;
  label: string;
  description: string;
  permission: string;
  severityFilter: boolean;
  available: boolean;
}

export interface Parameters {
  periodDays: number;
  severities: Severity[];
  limit: number;
}

export interface ReportResult {
  title: string;
  from: string;
  to: string;
  metrics: { label: string; value: string }[];
  seriesLabel: string;
  series: { label: string; value: number }[];
  columns: string[];
  rows: string[][];
}

export interface ReportSummary {
  id: string;
  reference: string;
  name: string;
  reportType: ReportType;
  typeLabel: string;
  schedule: Schedule;
  nextRunAt: string | null;
  shared: boolean;
  ownerId: string;
  ownerName: string | null;
  lastRunAt: string | null;
  lastRunStatus: 'SUCCEEDED' | 'FAILED' | null;
  runCount: number;
}

export interface RunSummary {
  id: string;
  reference: string;
  reportId: string;
  reportName: string;
  reportType: ReportType;
  trigger: 'MANUAL' | 'SCHEDULED';
  status: 'SUCCEEDED' | 'FAILED';
  periodFrom: string;
  periodTo: string;
  rowCount: number;
  error: string | null;
  generatedByName: string | null;
  generatedAt: string;
  durationMs: number;
}

export interface ReportDetail {
  summary: ReportSummary;
  description: string | null;
  parameters: Parameters;
  scheduleHour: number;
  scheduleDay: number | null;
  createdAt: string;
  updatedAt: string;
  version: number;
  canManage: boolean;
  runs: RunSummary[];
}

export interface RunDetail {
  summary: RunSummary;
  parameters: Parameters;
  result: ReportResult | null;
}

export interface ReportRequest {
  name: string;
  description: string | null;
  reportType: ReportType;
  parameters: Parameters;
  schedule: Schedule;
  scheduleHour: number;
  scheduleDay: number | null;
  shared: boolean;
  version?: number;
}

export interface Widget {
  key: string;
  title: string;
  reportType: ReportType;
  periodDays: number;
  severities: Severity[];
  view: WidgetView;
  wide: boolean;
}

export interface DashboardSummary {
  id: string;
  name: string;
  description: string | null;
  shared: boolean;
  ownerId: string;
  ownerName: string | null;
  widgetCount: number;
  updatedAt: string;
}

export interface DashboardDetail {
  summary: DashboardSummary;
  widgets: Widget[];
  version: number;
  canManage: boolean;
}

export interface DashboardData {
  id: string;
  generatedAt: string;
  widgets: { key: string; denied: boolean; result: ReportResult | null }[];
}

/** Human description of a schedule: "Every Monday at 07:00 UTC". */
export function describeSchedule(schedule: Schedule, hour: number, day: number | null): string {
  const time = `${String(hour).padStart(2, '0')}:00 UTC`;
  switch (schedule) {
    case 'DAILY':
      return `Every day at ${time}`;
    case 'WEEKLY':
      return `Every ${WEEKDAYS[(day ?? 1) - 1]} at ${time}`;
    case 'MONTHLY':
      return `On day ${day ?? 1} of every month at ${time}`;
    default:
      return 'Not scheduled';
  }
}

/** Bar widths (0–100) relative to the largest value. */
export function barWidths(values: number[]): number[] {
  const max = Math.max(0, ...values);
  return values.map((v) => (max > 0 ? Math.round((v / max) * 100) : 0));
}

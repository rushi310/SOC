/** Mirrors com.cybersoc.admin.AdminDtos and the audit log API. */
export interface RoleRef {
  id: string;
  code: string;
  name: string;
}

export interface UserSummary {
  id: string;
  email: string;
  displayName: string;
  status: 'ACTIVE' | 'INVITED' | 'DISABLED';
  locked: boolean;
  roles: RoleRef[];
  lastLoginAt: string | null;
  createdAt: string;
}

export interface AuditEntry {
  id: string;
  action: string;
  outcome: 'SUCCESS' | 'FAILURE';
  actorEmail: string | null;
  details: Record<string, unknown>;
  createdAt: string;
}

export interface UserDetail {
  summary: UserSummary;
  permissions: string[];
  activeSessions: number;
  passwordChangedAt: string | null;
  capabilities: { manage: boolean; self: boolean };
  recentActivity: AuditEntry[];
}

export interface PasswordLink {
  token: string;
  purpose: 'ACTIVATION' | 'RESET';
  expiresAt: string;
}

export interface PermissionView {
  code: string;
  description: string;
  group: string;
}

export interface RoleView {
  id: string;
  code: string;
  name: string;
  description: string;
  system: boolean;
  permissions: string[];
  users: number;
  version: number;
  grantable: boolean;
}

export interface TenantSettings {
  id: string;
  slug: string;
  name: string;
  environment: string;
  passwordMinLength: number;
  operator: boolean;
  status: string;
  createdAt: string;
  users: number;
  version: number;
}

export interface TenantSummary {
  id: string;
  slug: string;
  name: string;
  status: 'ACTIVE' | 'SUSPENDED';
  environment: string;
  operator: boolean;
  users: number;
  createdAt: string;
  suspendedAt: string | null;
  suspendedReason: string | null;
  version: number;
}

export interface SystemStatus {
  application: string;
  version: string;
  javaVersion: string;
  profiles: string[];
  startedAt: string;
  uptimeSeconds: number;
  database: string;
  databaseSizeBytes: number;
  migrations: { version: string; description: string; type: string; installedOn: string; success: boolean }[];
  /** Last run comes from the job's cluster lease: whichever API replica ran it. */
  jobs: { name: string; property: string; enabled: boolean; schedule: string; lastFinishedAt: string | null;
    lastOutcome: 'SUCCEEDED' | 'FAILED' | null; lastInstance: string | null }[];
  tenantData: Record<string, number>;
  integrationHealth: Record<string, number>;
}

export interface AuditLog {
  id: string;
  action: string;
  outcome: 'SUCCESS' | 'FAILURE';
  actorUserId: string | null;
  actorEmail: string | null;
  targetType: string | null;
  targetId: string | null;
  ipAddress: string | null;
  traceId: string | null;
  details: Record<string, unknown>;
  createdAt: string;
}

export interface AuditFilter {
  q: string;
  action: string;
  outcome: '' | 'SUCCESS' | 'FAILURE';
  targetType: string;
  from: string;
  to: string;
}

export const ENVIRONMENTS = ['PRODUCTION', 'STAGING', 'DEVELOPMENT', 'DEMO'];

/** The page a user opens to set a password. The token is in the fragment, so it never reaches a server log or Referer. */
export function passwordLinkUrl(link: PasswordLink, origin = window.location.origin): string {
  return `${origin}/reset-password#token=${encodeURIComponent(link.token)}`;
}

/** Groups permission codes by their prefix (alerts.read → alerts). */
export function groupPermissions(permissions: PermissionView[]): { group: string; permissions: PermissionView[] }[] {
  const groups = new Map<string, PermissionView[]>();
  for (const p of permissions) {
    groups.set(p.group, [...(groups.get(p.group) ?? []), p]);
  }
  return [...groups.entries()].map(([group, items]) => ({ group, permissions: items }));
}

/** yyyy-mm-dd (date input) to an ISO instant at the start (or end) of that UTC day. */
export function dayToInstant(day: string, endOfDay = false): string | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) {
    return null;
  }
  const start = new Date(`${day}T00:00:00Z`);
  return new Date(start.getTime() + (endOfDay ? 86_400_000 : 0)).toISOString();
}

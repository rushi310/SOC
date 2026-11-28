/** Mirrors com.cybersoc.auth.dto.AuthDtos on the backend. */
export interface AuthUser {
  id: string;
  tenantId: string;
  email: string;
  displayName: string;
  roles: string[];
  permissions: string[];
}

/** Body of POST /auth/login and /auth/refresh. The refresh token is never here: it is an HttpOnly cookie. */
export interface AuthResponse {
  accessToken: string;
  tokenType: 'Bearer';
  expiresIn: number;
  user: AuthUser;
}

export interface LoginRequest {
  email: string;
  password: string;
}

/** Permission codes (match the backend `permissions` table). */
export const Permission = {
  DashboardRead: 'dashboard.read',
  AlertsRead: 'alerts.read',
  AlertsAssign: 'alerts.assign',
  AlertsClose: 'alerts.close',
  IncidentsRead: 'incidents.read',
  IncidentsUpdate: 'incidents.update',
  IncidentsContain: 'incidents.contain',
  ContainmentApprove: 'containment.approve',
  InvestigationsRead: 'investigations.read',
  InvestigationsManage: 'investigations.manage',
  IntelRead: 'intel.read',
  IntelManage: 'intel.manage',
  HuntsRead: 'hunts.read',
  HuntsManage: 'hunts.manage',
  DetectionsRead: 'detections.read',
  DetectionsManage: 'detections.manage',
  PlaybooksRead: 'playbooks.read',
  PlaybooksManage: 'playbooks.manage',
  PlaybooksRun: 'playbooks.run',
  PlaybooksApprove: 'playbooks.approve',
  IntegrationsRead: 'integrations.read',
  IntegrationsManage: 'integrations.manage',
  DetectionsDeploy: 'detections.deploy',
  AssetsRead: 'assets.read',
  AssetsManage: 'assets.manage',
  ExposuresRead: 'exposures.read',
  ExposuresManage: 'exposures.manage',
  ReportsRead: 'reports.read',
  ReportsManage: 'reports.manage',
  UsersManage: 'users.manage',
  RolesManage: 'roles.manage',
  TenantManage: 'tenant.manage',
  TenantsManage: 'tenants.manage',
  SystemRead: 'system.read',
  AuditRead: 'audit.read'
} as const;

/** Any of these opens the Administration section (each tab checks its own permission). */
export const ADMIN_PERMISSIONS: readonly string[] = [Permission.UsersManage, Permission.RolesManage, Permission.TenantManage,
  Permission.TenantsManage, Permission.SystemRead, Permission.AuditRead];

export type PermissionCode = typeof Permission[keyof typeof Permission];

export const ROLE_LABELS: Record<string, string> = {
  PLATFORM_OWNER: 'Platform Owner',
  SOC_MANAGER: 'SOC Manager',
  TIER1_ANALYST: 'Tier 1 Analyst',
  TIER2_RESPONDER: 'Tier 2 Incident Responder',
  THREAT_HUNTER: 'Threat Hunter',
  DETECTION_ENGINEER: 'Detection Engineer',
  THREAT_INTEL_ANALYST: 'Threat Intelligence Analyst',
  AUDITOR: 'Read-only Auditor'
};

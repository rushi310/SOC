import { HttpClient, HttpParams, HttpResponse } from '@angular/common/http';
import { Injectable } from '@angular/core';
import { Observable, map } from 'rxjs';

import { environment } from '../../../../environments/environment';
import { PageResponse } from '../../../core/models/api.model';
import {
  AuditFilter,
  AuditLog,
  PasswordLink,
  PermissionView,
  RoleView,
  SystemStatus,
  TenantSettings,
  TenantSummary,
  UserDetail,
  UserSummary,
  dayToInstant
} from '../models/admin.models';

/** Typed client for /api/v1/admin/** and /api/v1/audit-logs. */
@Injectable()
export class AdminApiService {
  private readonly api = environment.apiBaseUrl;

  constructor(private readonly http: HttpClient) {}

  // users
  users(q = '', status = ''): Observable<UserSummary[]> {
    let params = new HttpParams();
    if (q.trim()) {
      params = params.set('q', q.trim());
    }
    if (status) {
      params = params.set('status', status);
    }
    return this.http.get<UserSummary[]>(`${this.api}/admin/users`, { params });
  }

  user(id: string): Observable<UserDetail> {
    return this.http.get<UserDetail>(`${this.api}/admin/users/${id}`);
  }

  invite(email: string, displayName: string, roleIds: string[]): Observable<{ user: UserDetail; activation: PasswordLink }> {
    return this.http.post<{ user: UserDetail; activation: PasswordLink }>(`${this.api}/admin/users`,
      { email: email.trim(), displayName: displayName.trim(), roleIds });
  }

  rename(id: string, displayName: string): Observable<UserDetail> {
    return this.http.patch<UserDetail>(`${this.api}/admin/users/${id}`, { displayName: displayName.trim() });
  }

  setRoles(id: string, roleIds: string[]): Observable<UserDetail> {
    return this.http.put<UserDetail>(`${this.api}/admin/users/${id}/roles`, { roleIds });
  }

  userAction(id: string, action: 'disable' | 'enable' | 'unlock' | 'revoke-sessions'): Observable<UserDetail> {
    return this.http.post<UserDetail>(`${this.api}/admin/users/${id}/${action}`, {});
  }

  passwordLink(id: string): Observable<PasswordLink> {
    return this.http.post<PasswordLink>(`${this.api}/admin/users/${id}/password-link`, {});
  }

  // roles
  roles(): Observable<RoleView[]> {
    return this.http.get<RoleView[]>(`${this.api}/admin/roles`);
  }

  role(id: string): Observable<RoleView> {
    return this.http.get<RoleView>(`${this.api}/admin/roles/${id}`);
  }

  permissions(): Observable<PermissionView[]> {
    return this.http.get<PermissionView[]>(`${this.api}/admin/permissions`);
  }

  saveRole(existing: RoleView | null, name: string, description: string, permissions: string[]): Observable<RoleView> {
    const body = { name: name.trim(), description: description.trim() || null, permissions };
    return existing
      ? this.http.put<RoleView>(`${this.api}/admin/roles/${existing.id}`, { ...body, version: existing.version })
      : this.http.post<RoleView>(`${this.api}/admin/roles`, body);
  }

  deleteRole(role: RoleView): Observable<void> {
    return this.http.delete<void>(`${this.api}/admin/roles/${role.id}`, { params: { version: role.version } });
  }

  // organisation and platform
  settings(): Observable<TenantSettings> {
    return this.http.get<TenantSettings>(`${this.api}/admin/tenant`);
  }

  saveSettings(current: TenantSettings, name: string, environmentLabel: string, passwordMinLength: number): Observable<TenantSettings> {
    return this.http.put<TenantSettings>(`${this.api}/admin/tenant`,
      { name: name.trim(), environment: environmentLabel, passwordMinLength, version: current.version });
  }

  tenants(): Observable<TenantSummary[]> {
    return this.http.get<TenantSummary[]>(`${this.api}/admin/tenants`);
  }

  createTenant(slug: string, name: string, ownerEmail: string, ownerName: string):
    Observable<{ tenant: TenantSummary; ownerEmail: string; activation: PasswordLink }> {
    return this.http.post<{ tenant: TenantSummary; ownerEmail: string; activation: PasswordLink }>(`${this.api}/admin/tenants`,
      { slug: slug.trim(), name: name.trim(), ownerEmail: ownerEmail.trim(), ownerName: ownerName.trim() });
  }

  suspend(t: TenantSummary, reason: string): Observable<TenantSummary> {
    return this.http.post<TenantSummary>(`${this.api}/admin/tenants/${t.id}/suspend`, { reason: reason.trim(), version: t.version });
  }

  reactivate(t: TenantSummary): Observable<TenantSummary> {
    return this.http.post<TenantSummary>(`${this.api}/admin/tenants/${t.id}/reactivate`, { version: t.version });
  }

  system(): Observable<SystemStatus> {
    return this.http.get<SystemStatus>(`${this.api}/admin/system`);
  }

  // audit
  audit(filter: AuditFilter, page: number, size = 25): Observable<PageResponse<AuditLog>> {
    return this.http.get<PageResponse<AuditLog>>(`${this.api}/audit-logs`, { params: auditParams(filter).set('page', page).set('size', size) });
  }

  auditActions(): Observable<string[]> {
    return this.http.get<string[]>(`${this.api}/audit-logs/actions`);
  }

  exportAudit(filter: AuditFilter): Observable<Blob> {
    return this.http.get(`${this.api}/audit-logs/export`, { params: auditParams(filter), responseType: 'blob', observe: 'response' })
      .pipe(map((r: HttpResponse<Blob>) => r.body ?? new Blob()));
  }
}

export function auditParams(f: AuditFilter): HttpParams {
  let params = new HttpParams();
  const set = (key: string, value: string | null) => {
    if (value && value.trim()) {
      params = params.set(key, value.trim());
    }
  };
  set('q', f.q);
  set('action', f.action);
  set('outcome', f.outcome);
  set('targetType', f.targetType);
  set('from', f.from ? dayToInstant(f.from) : null);
  set('to', f.to ? dayToInstant(f.to, true) : null);
  return params;
}

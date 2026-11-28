import { ChangeDetectionStrategy, Component, EventEmitter, Output } from '@angular/core';

import { ADMIN_PERMISSIONS, Permission } from '../../core/auth/auth.models';
import { CurrentTenantService } from '../../core/services/current-tenant.service';

interface NavigationItem {
  label: string;
  icon: string;
  route: string;
  /** Shown only to users holding this permission (UX; the API enforces it too). */
  permission: string | readonly string[];
}

@Component({
  selector: 'app-sidebar',
  templateUrl: './sidebar.component.html',
  styleUrls: ['./sidebar.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class SidebarComponent {
  /** The signed-in user's organisation (the workspace is never hard-coded). */
  readonly tenant$ = this.tenants.tenant$;

  constructor(private readonly tenants: CurrentTenantService) {}

  /** Emitted when a link is clicked, so the mobile drawer can close. */
  @Output() readonly navigated = new EventEmitter<void>();

  readonly navigationItems: NavigationItem[] = [
    { label: 'Command Center', icon: 'dashboard', route: '/dashboard', permission: Permission.DashboardRead },
    { label: 'Alert Operations', icon: 'notifications_active', route: '/alerts', permission: Permission.AlertsRead },
    { label: 'Incident Response', icon: 'crisis_alert', route: '/incidents', permission: Permission.IncidentsRead },
    { label: 'Investigations', icon: 'search', route: '/investigations', permission: Permission.InvestigationsRead },
    { label: 'Threat Intelligence', icon: 'travel_explore', route: '/threat-intelligence', permission: Permission.IntelRead },
    { label: 'Threat Hunting', icon: 'radar', route: '/threat-hunting', permission: Permission.HuntsRead },
    { label: 'Detection Engineering', icon: 'rule', route: '/detection-engineering', permission: Permission.DetectionsRead },
    { label: 'Automation', icon: 'account_tree', route: '/playbooks', permission: Permission.PlaybooksRead },
    { label: 'Assets', icon: 'devices', route: '/assets', permission: Permission.AssetsRead },
    { label: 'Exposure', icon: 'shield', route: '/exposure', permission: Permission.ExposuresRead },
    { label: 'Integrations', icon: 'hub', route: '/integrations', permission: Permission.IntegrationsRead },
    { label: 'Reports', icon: 'summarize', route: '/reports', permission: Permission.ReportsRead },
    { label: 'Administration', icon: 'admin_panel_settings', route: '/administration', permission: ADMIN_PERMISSIONS }
  ];
}

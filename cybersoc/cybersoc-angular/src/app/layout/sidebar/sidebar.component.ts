import { ChangeDetectionStrategy, Component, EventEmitter, Output } from '@angular/core';

import { Permission } from '../../core/auth/auth.models';

interface NavigationItem {
  label: string;
  icon: string;
  route: string;
  /** Shown only to users holding this permission (UX; the API enforces it too). */
  permission: string;
}

@Component({
  selector: 'app-sidebar',
  templateUrl: './sidebar.component.html',
  styleUrls: ['./sidebar.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class SidebarComponent {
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
    { label: 'Integrations', icon: 'hub', route: '/integrations', permission: Permission.IntegrationsRead }
  ];
}

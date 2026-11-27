import { ChangeDetectionStrategy, Component } from '@angular/core';

import { Permission } from '../../../../core/auth/auth.models';

/** Threat Hunting section: sub-navigation for the dashboard, saved hunts and the query console. */
@Component({
  selector: 'app-hunting-shell',
  template: `
    <nav class="cs-subnav" aria-label="Threat hunting sections">
      <a routerLink="dashboard" routerLinkActive="active">Dashboard</a>
      <a routerLink="hunts" routerLinkActive="active">Hunts</a>
      <a routerLink="console" routerLinkActive="active" *appHasPermission="permission.HuntsManage">Query console</a>
    </nav>
    <router-outlet></router-outlet>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class HuntingShellComponent {
  readonly permission = Permission;
}

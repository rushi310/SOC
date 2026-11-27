import { ChangeDetectionStrategy, Component } from '@angular/core';

/** Threat Intelligence section: sub-navigation for indicators, actors, campaigns and reports. */
@Component({
  selector: 'app-intel-shell',
  template: `
    <nav class="cs-subnav" aria-label="Threat intelligence sections">
      <a *ngFor="let s of sections" [routerLink]="s.path" routerLinkActive="active">{{ s.label }}</a>
    </nav>
    <router-outlet></router-outlet>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IntelShellComponent {
  readonly sections = [
    { path: 'indicators', label: 'Indicators' },
    { path: 'actors', label: 'Threat actors' },
    { path: 'campaigns', label: 'Campaigns' },
    { path: 'reports', label: 'Reports' }
  ];
}

import { ChangeDetectionStrategy, Component } from '@angular/core';

/** Detection Engineering section: sub-navigation for rules and ATT&CK coverage. */
@Component({
  selector: 'app-detection-shell',
  template: `
    <nav class="cs-subnav" aria-label="Detection engineering sections">
      <a *ngFor="let s of sections" [routerLink]="s.path" routerLinkActive="active">{{ s.label }}</a>
    </nav>
    <router-outlet></router-outlet>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class DetectionShellComponent {
  readonly sections = [
    { path: 'rules', label: 'Detection rules' },
    { path: 'coverage', label: 'ATT&CK coverage' }
  ];
}

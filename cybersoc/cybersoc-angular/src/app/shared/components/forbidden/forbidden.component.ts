import { ChangeDetectionStrategy, Component } from '@angular/core';

/** Shown by PermissionGuard when the signed-in user lacks the permission a route needs. */
@Component({
  selector: 'app-forbidden',
  template: `
    <section class="forbidden">
      <mat-icon>lock</mat-icon>
      <h1>Access denied</h1>
      <p>Your role does not include permission to open this page. Contact your SOC manager if you need access.</p>
      <a routerLink="/dashboard" mat-stroked-button color="primary">Back to Command Center</a>
    </section>
  `,
  styles: [`
    .forbidden { max-width: 460px; margin: 10vh auto; padding: 32px; text-align: center; background: var(--cs-surface);
                 border: 1px solid var(--cs-border); border-radius: 10px; }
    .forbidden mat-icon { width: 40px; height: 40px; font-size: 40px; color: #fb923c; }
    h1 { margin: 12px 0 8px; font-size: 20px; color: var(--cs-text-strong); }
    p { color: var(--cs-text-muted); font-size: 13px; margin-bottom: 20px; }
  `],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ForbiddenComponent {}

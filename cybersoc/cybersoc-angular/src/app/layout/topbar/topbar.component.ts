import { ChangeDetectionStrategy, Component, EventEmitter, Output } from '@angular/core';
import { ActivatedRoute, NavigationEnd, Router } from '@angular/router';
import { Observable, filter, map, startWith } from 'rxjs';

import { AuthUser, ROLE_LABELS } from '../../core/auth/auth.models';
import { AuthService } from '../../core/auth/auth.service';

@Component({
  selector: 'app-topbar',
  templateUrl: './topbar.component.html',
  styleUrls: ['./topbar.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class TopbarComponent {
  /** Mobile only: open/close the sidebar drawer. */
  @Output() readonly menuToggle = new EventEmitter<void>();

  readonly user$: Observable<AuthUser | null> = this.auth.user$;

  /** Deepest active route's data.breadcrumb, updated on every navigation. */
  readonly breadcrumb$: Observable<string> = this.router.events.pipe(
    filter((event) => event instanceof NavigationEnd),
    startWith(null),
    map(() => TopbarComponent.deepestBreadcrumb(this.route))
  );

  signingOut = false;

  constructor(
    private readonly auth: AuthService,
    private readonly router: Router,
    private readonly route: ActivatedRoute
  ) {}

  roleLabel(user: AuthUser): string {
    const role = user.roles[0];
    return role ? ROLE_LABELS[role] ?? role : 'No role assigned';
  }

  logout(): void {
    this.signingOut = true;
    this.auth.logout().subscribe(() =>
      this.router.navigate(['/login'], { queryParams: { reason: 'logged-out' } })
    );
  }

  static deepestBreadcrumb(route: ActivatedRoute): string {
    let current: ActivatedRoute | null = route;
    let label = '';
    while (current) {
      const value = current.snapshot?.data?.['breadcrumb'] as string | undefined;
      if (value) {
        label = value;
      }
      current = current.firstChild;
    }
    return label;
  }
}

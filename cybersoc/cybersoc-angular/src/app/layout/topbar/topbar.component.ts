import { ChangeDetectionStrategy, Component, ElementRef, EventEmitter, HostListener, Output } from '@angular/core';
import { ActivatedRoute, NavigationEnd, Router } from '@angular/router';
import { Observable, filter, map, startWith } from 'rxjs';

import { AuthUser, ROLE_LABELS } from '../../core/auth/auth.models';
import { AuthService } from '../../core/auth/auth.service';
import { CurrentTenant, CurrentTenantService } from '../../core/services/current-tenant.service';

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

  /** The signed-in user's organisation and its environment label (hidden on failure). */
  readonly tenant$: Observable<CurrentTenant | null> = this.tenants.tenant$;

  signingOut = false;
  menuOpen = false;

  constructor(
    private readonly host: ElementRef<HTMLElement>,
    private readonly auth: AuthService,
    private readonly router: Router,
    private readonly route: ActivatedRoute,
    private readonly tenants: CurrentTenantService
  ) {}

  roleLabel(user: AuthUser): string {
    const role = user.roles[0];
    return role ? ROLE_LABELS[role] ?? role : 'No role assigned';
  }

  toggleMenu(): void {
    this.menuOpen = !this.menuOpen;
  }

  closeMenu(): void {
    this.menuOpen = false;
  }

  /** Clicking anywhere outside the profile menu closes it. */
  @HostListener('document:click', ['$event.target'])
  onDocumentClick(target: EventTarget | null): void {
    if (this.menuOpen && !(target instanceof Node && this.host.nativeElement.querySelector('.profile')?.contains(target))) {
      this.menuOpen = false;
    }
  }

  @HostListener('document:keydown.escape')
  onEscape(): void {
    this.menuOpen = false;
  }

  logout(): void {
    this.signingOut = true;
    this.menuOpen = false;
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

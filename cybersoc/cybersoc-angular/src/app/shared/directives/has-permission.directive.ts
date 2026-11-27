import { ChangeDetectorRef, Directive, Input, OnDestroy, OnInit, TemplateRef, ViewContainerRef } from '@angular/core';
import { Subject, takeUntil } from 'rxjs';

import { AuthService } from '../../core/auth/auth.service';

/**
 * Renders its element only if the user has ANY of the given permissions:
 *   <button *appHasPermission="'alerts.assign'">Assign</button>
 *   <a *appHasPermission="['incidents.read', 'alerts.read']">...</a>
 * Re-evaluates when the signed-in user changes. Hiding is UX only; the API enforces the rule.
 */
@Directive({ selector: '[appHasPermission]' })
export class HasPermissionDirective implements OnInit, OnDestroy {
  private required: string[] = [];
  private hasView = false;
  private readonly destroy$ = new Subject<void>();

  constructor(
    private readonly template: TemplateRef<unknown>,
    private readonly viewContainer: ViewContainerRef,
    private readonly auth: AuthService,
    private readonly cdr: ChangeDetectorRef
  ) {}

  @Input() set appHasPermission(value: string | readonly string[] | null | undefined) {
    this.required = value == null ? [] : typeof value === 'string' ? [value] : [...value];
    this.render();
  }

  ngOnInit(): void {
    this.auth.user$.pipe(takeUntil(this.destroy$)).subscribe(() => this.render());
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }

  private render(): void {
    const allowed = this.required.length === 0 || this.auth.hasAnyPermission(this.required);
    if (allowed && !this.hasView) {
      this.viewContainer.createEmbeddedView(this.template);
      this.hasView = true;
      this.cdr.markForCheck(); // OnPush hosts would not otherwise render the new view
    } else if (!allowed && this.hasView) {
      this.viewContainer.clear();
      this.hasView = false;
      this.cdr.markForCheck();
    }
  }
}

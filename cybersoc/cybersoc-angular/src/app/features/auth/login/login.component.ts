import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy, OnInit, ViewChild } from '@angular/core';
import { FormBuilder, FormGroupDirective, Validators } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { Subject, finalize, takeUntil } from 'rxjs';

import { environment } from '../../../../environments/environment';
import { AuthService } from '../../../core/auth/auth.service';
import { ApiError } from '../../../core/models/api.model';

const DEFAULT_REDIRECT = '/dashboard';

/** Synthetic local-only accounts (see db/seed/R__02_demo_users.sql). Shown only when showDemoAccounts is true. */
const DEMO_ACCOUNTS = [
  { email: 'owner@cybersoc.example', role: 'Platform Owner' },
  { email: 'manager@cybersoc.example', role: 'SOC Manager' },
  { email: 'tier1@cybersoc.example', role: 'Tier 1 Analyst' },
  { email: 'tier2@cybersoc.example', role: 'Tier 2 Responder' },
  { email: 'hunter@cybersoc.example', role: 'Threat Hunter' },
  { email: 'detection@cybersoc.example', role: 'Detection Engineer' },
  { email: 'intel@cybersoc.example', role: 'Threat Intel Analyst' },
  { email: 'auditor@cybersoc.example', role: 'Read-only Auditor' }
];

@Component({
  selector: 'app-login',
  templateUrl: './login.component.html',
  styleUrls: ['./login.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class LoginComponent implements OnInit, OnDestroy {
  readonly form = this.fb.nonNullable.group({
    email: ['', [Validators.required, Validators.email, Validators.maxLength(254)]],
    password: ['', [Validators.required, Validators.maxLength(128)]]
  });

  readonly demoAccounts = environment.showDemoAccounts ? DEMO_ACCOUNTS : [];
  submitting = false;
  hidePassword = true;
  errorMessage: string | null = null;
  infoMessage: string | null = null;

  @ViewChild(FormGroupDirective) private formDirective?: FormGroupDirective;

  private readonly destroy$ = new Subject<void>();

  constructor(
    private readonly fb: FormBuilder,
    private readonly auth: AuthService,
    private readonly router: Router,
    private readonly route: ActivatedRoute,
    private readonly cdr: ChangeDetectorRef
  ) {}

  ngOnInit(): void {
    if (this.auth.isAuthenticated()) {
      this.router.navigateByUrl(this.returnUrl());
      return;
    }
    const reason = this.route.snapshot.queryParamMap.get('reason');
    this.infoMessage =
      reason === 'expired' ? 'Your session has expired. Please sign in again.'
      : reason === 'logged-out' ? 'You have been signed out.'
      : null;
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }

  useDemoAccount(email: string): void {
    this.form.patchValue({ email });
  }

  submit(): void {
    if (this.form.invalid || this.submitting) {
      this.form.markAllAsTouched();
      return;
    }
    this.submitting = true;
    this.errorMessage = null;
    this.infoMessage = null;

    const { email, password } = this.form.getRawValue();
    this.auth
      .login({ email: email.trim(), password })
      .pipe(
        finalize(() => {
          this.submitting = false;
          this.cdr.markForCheck();
        }),
        takeUntil(this.destroy$)
      )
      .subscribe({
        next: () => this.router.navigateByUrl(this.returnUrl()),
        error: (error: ApiError) => {
          this.errorMessage = LoginComponent.messageFor(error);
          // resetForm() also clears the "submitted" flag, so the emptied password field
          // is not immediately painted red with "Password is required".
          this.formDirective?.resetForm({ email, password: '' });
        }
      });
  }

  /**
   * Only same-app paths are accepted. "//evil.example" or "https://..." would turn the login page
   * into an open redirect that phishing links could abuse.
   */
  returnUrl(): string {
    const candidate = this.route.snapshot.queryParamMap.get('returnUrl');
    const isSafe = !!candidate && candidate.startsWith('/') && !candidate.startsWith('//')
      && !candidate.startsWith('/\\') && !candidate.startsWith('/login');
    return isSafe ? candidate : DEFAULT_REDIRECT;
  }

  static messageFor(error: ApiError): string {
    switch (error.status) {
      case 401: return 'Invalid email or password.';
      case 429: return error.message;
      case 0: return error.message;
      default: return 'Sign-in failed. Please try again.';
    }
  }
}

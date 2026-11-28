import { HttpClient } from '@angular/common/http';
import { ChangeDetectionStrategy, ChangeDetectorRef, Component, NgModule, OnInit } from '@angular/core';
import { AbstractControl, FormBuilder, ReactiveFormsModule, ValidationErrors, Validators } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { ActivatedRoute, Router, RouterModule } from '@angular/router';

import { environment } from '../../../../environments/environment';
import { ApiError } from '../../../core/models/api.model';
import { SharedModule } from '../../../shared/shared.module';

interface LinkInfo {
  email: string;
  displayName: string;
  purpose: 'ACTIVATION' | 'RESET';
  expiresAt: string;
  minLength: number;
}

/** Reads the token from the URL fragment (#token=…): fragments are never sent to servers or in Referer headers. */
export function tokenFromFragment(fragment: string | null): string | null {
  if (!fragment) {
    return null;
  }
  const value = new URLSearchParams(fragment).get('token');
  return value && value.length <= 100 ? value : null;
}

function matching(group: AbstractControl): ValidationErrors | null {
  return group.get('password')?.value === group.get('confirm')?.value ? null : { mismatch: true };
}

/** Public page of a one-time activation or reset link: choose a password, then sign in. */
@Component({
  selector: 'app-reset-password',
  styleUrls: ['../login/login.component.scss'],
  template: `
    <main class="login-page">
      <section class="login-card" aria-labelledby="reset-title">
        <header class="brand"><div class="brand-icon"><mat-icon>security</mat-icon></div>
          <div><h1>CyberSOC</h1><span>COMMAND CENTER</span></div></header>
        <h2 id="reset-title">{{ info?.purpose === 'ACTIVATION' ? 'Activate your account' : 'Choose a new password' }}</h2>
        <div class="banner banner--error" role="alert" *ngIf="error"><mat-icon>error_outline</mat-icon>{{ error }}</div>
        <div class="banner banner--info" role="status" *ngIf="done"><mat-icon>check_circle</mat-icon>
          Your password is set. <a routerLink="/login">Sign in</a></div>
        <form *ngIf="info && !done" [formGroup]="form" (ngSubmit)="submit()" novalidate>
          <p class="muted">For <strong>{{ info.displayName }}</strong> ({{ info.email }}). Use at least {{ info.minLength }} characters;
            a passphrase of several words works well. This link works once and ends {{ info.expiresAt | date: 'dd MMM, HH:mm' }}.</p>
          <input type="email" [value]="info.email" autocomplete="username" hidden>
          <mat-form-field appearance="outline"><mat-label>New password</mat-label>
            <input matInput formControlName="password" type="password" autocomplete="new-password" required>
            <mat-error>Use at least {{ info.minLength }} characters.</mat-error></mat-form-field>
          <mat-form-field appearance="outline"><mat-label>Repeat password</mat-label>
            <input matInput formControlName="confirm" type="password" autocomplete="new-password" required></mat-form-field>
          <p class="cs-error" *ngIf="form.touched && form.hasError('mismatch')">The passwords do not match.</p>
          <button mat-flat-button color="primary" type="submit" class="submit" [disabled]="busy">Set password</button>
        </form>
      </section>
    </main>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ResetPasswordComponent implements OnInit {
  info: LinkInfo | null = null;
  error: string | null = null;
  done = false;
  busy = false;
  private token: string | null = null;
  readonly form = this.fb.nonNullable.group({ password: ['', Validators.required], confirm: ['', Validators.required] },
    { validators: matching });

  constructor(private readonly http: HttpClient, private readonly route: ActivatedRoute, private readonly router: Router,
              private readonly fb: FormBuilder, private readonly cdr: ChangeDetectorRef) {}

  ngOnInit(): void {
    this.token = tokenFromFragment(this.route.snapshot.fragment);
    // Drop the token from the address bar and history right away.
    this.router.navigate([], { relativeTo: this.route, replaceUrl: true, fragment: undefined });
    if (!this.token) {
      this.error = 'This link is incomplete. Ask an administrator for a new one.';
      return;
    }
    this.http.post<LinkInfo>(`${environment.apiBaseUrl}/auth/password-reset/inspect`, { token: this.token }).subscribe({
      next: (info) => {
        this.info = info;
        this.form.controls.password.addValidators(Validators.minLength(info.minLength));
        this.cdr.markForCheck();
      },
      error: (e: ApiError) => {
        this.error = e.message;
        this.cdr.markForCheck();
      }
    });
  }

  submit(): void {
    if (this.form.invalid || !this.token) {
      this.form.markAllAsTouched();
      return;
    }
    this.busy = true;
    this.error = null;
    this.http.post<void>(`${environment.apiBaseUrl}/auth/password-reset`,
      { token: this.token, newPassword: this.form.getRawValue().password }).subscribe({
      next: () => {
        this.done = true;
        this.busy = false;
        this.token = null;
        this.form.reset();
        this.cdr.markForCheck();
      },
      error: (e: ApiError) => {
        this.error = e.message;
        this.busy = false;
        this.cdr.markForCheck();
      }
    });
  }
}

/** Lazy-loaded at /reset-password, outside the authenticated layout. */
@NgModule({
  declarations: [ResetPasswordComponent],
  imports: [SharedModule, ReactiveFormsModule, MatButtonModule, MatFormFieldModule, MatIconModule, MatInputModule,
    RouterModule.forChild([{ path: '', component: ResetPasswordComponent, title: 'Set password · CyberSOC' }])]
})
export class ResetPasswordModule {}

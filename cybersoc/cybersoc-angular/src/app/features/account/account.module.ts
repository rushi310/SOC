import { HttpClient } from '@angular/common/http';
import { ChangeDetectionStrategy, ChangeDetectorRef, Component, NgModule, OnDestroy } from '@angular/core';
import { FormBuilder, ReactiveFormsModule, Validators } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { RouterModule } from '@angular/router';

import { environment } from '../../../environments/environment';
import { AuthService } from '../../core/auth/auth.service';
import { ROLE_LABELS } from '../../core/auth/auth.models';
import { TOUCHED_ERROR_STATE } from '../../core/forms/touched-error-state-matcher';
import { SharedModule } from '../../shared/shared.module';
import { ActionRunner } from '../../shared/utils/action-runner';

/** The signed-in user's account: who they are and a form to change their password (other sessions are signed out). */
@Component({
  selector: 'app-account',
  template: `
    <section class="cs-page narrow" *ngIf="auth.user$ | async as user">
      <header class="cs-page-header"><div><h1>Your account</h1><p class="mono">{{ user.email }}</p></div></header>
      <div class="cs-card"><dl class="cs-facts">
        <dt>Name</dt><dd>{{ user.displayName }}</dd>
        <dt>Roles</dt><dd>{{ roles(user.roles) }}</dd>
        <dt>Permissions</dt><dd class="small">{{ user.permissions.length }}</dd>
      </dl></div>
      <form class="cs-card cs-form confirm" [formGroup]="form" (ngSubmit)="change()">
        <h3>Change password</h3>
        <input type="email" [value]="user.email" autocomplete="username" hidden>
        <mat-form-field appearance="outline"><mat-label>Current password</mat-label>
          <input matInput type="password" formControlName="currentPassword" autocomplete="current-password" required></mat-form-field>
        <mat-form-field appearance="outline"><mat-label>New password</mat-label>
          <input matInput type="password" formControlName="newPassword" autocomplete="new-password" required>
          <mat-hint>At least your organisation's minimum length (12 or more); your other sessions will be signed out.</mat-hint></mat-form-field>
        <p class="cs-error" role="alert" *ngIf="runner.error">{{ runner.error.message }}</p>
        <p class="simulated-note" role="status" *ngIf="changed"><mat-icon>check_circle</mat-icon>Password changed. Other sessions were signed out.</p>
        <div class="cs-actions"><button mat-flat-button color="primary" type="submit" [disabled]="runner.busy">Change password</button></div>
      </form>
    </section>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class AccountComponent implements OnDestroy {
  readonly runner = new ActionRunner(this.cdr);
  changed = false;
  readonly form = this.fb.nonNullable.group({ currentPassword: ['', Validators.required], newPassword: ['', Validators.required] });

  constructor(readonly auth: AuthService, private readonly http: HttpClient, private readonly fb: FormBuilder,
              private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  roles(codes: string[]): string {
    return codes.map((c) => ROLE_LABELS[c] ?? c).join(', ') || 'No role';
  }

  change(): void {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    this.changed = false;
    this.runner.run(this.http.post<void>(`${environment.apiBaseUrl}/auth/password`, this.form.getRawValue()), () => {
      this.changed = true;
      this.form.reset();
    });
  }
}

/** Lazy-loaded at /account (any signed-in user). */
@NgModule({
  declarations: [AccountComponent],
  imports: [SharedModule, ReactiveFormsModule, MatButtonModule, MatFormFieldModule, MatIconModule, MatInputModule,
    RouterModule.forChild([{ path: '', component: AccountComponent }])],
  providers: [TOUCHED_ERROR_STATE]
})
export class AccountModule {}

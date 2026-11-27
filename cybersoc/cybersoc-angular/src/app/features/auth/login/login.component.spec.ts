import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatProgressSpinnerModule } from '@angular/material/progress-spinner';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { ActivatedRoute, Router, convertToParamMap } from '@angular/router';
import { Subject, of, throwError } from 'rxjs';

import { AuthUser } from '../../../core/auth/auth.models';
import { AuthService } from '../../../core/auth/auth.service';
import { ApiError } from '../../../core/models/api.model';
import { makeUser } from '../../../testing/auth-testing';
import { LoginComponent } from './login.component';

describe('LoginComponent', () => {
  let fixture: ComponentFixture<LoginComponent>;
  let component: LoginComponent;
  let auth: jasmine.SpyObj<AuthService>;
  let router: jasmine.SpyObj<Router>;
  let queryParams: Record<string, string>;

  const apiError = (status: number, message = 'x'): ApiError => ({ status, code: 'C', message, fieldErrors: [] });
  const text = () => (fixture.nativeElement as HTMLElement).textContent ?? '';

  async function setup(): Promise<void> {
    await TestBed.configureTestingModule({
      declarations: [LoginComponent],
      imports: [ReactiveFormsModule, MatFormFieldModule, MatInputModule, MatButtonModule, MatIconModule,
        MatProgressSpinnerModule, NoopAnimationsModule],
      providers: [
        { provide: AuthService, useValue: auth },
        { provide: Router, useValue: router },
        { provide: ActivatedRoute, useValue: { snapshot: { queryParamMap: convertToParamMap(queryParams) } } }
      ]
    }).compileComponents();
    fixture = TestBed.createComponent(LoginComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  }

  function fill(email: string, password: string): void {
    component.form.setValue({ email, password });
  }

  beforeEach(() => {
    auth = jasmine.createSpyObj<AuthService>('AuthService', ['login', 'isAuthenticated']);
    auth.isAuthenticated.and.returnValue(false);
    router = jasmine.createSpyObj<Router>('Router', ['navigateByUrl']);
    queryParams = {};
  });

  it('does not call the API while the form is invalid', async () => {
    await setup();
    fill('not-an-email', '');

    component.submit();

    expect(auth.login).not.toHaveBeenCalled();
    expect(component.form.controls.email.hasError('email')).toBeTrue();
    expect(component.form.controls.password.hasError('required')).toBeTrue();
  });

  it('signs in and navigates to the dashboard', async () => {
    auth.login.and.returnValue(of(makeUser()));
    await setup();
    const password = `pw-${Math.random().toString(36).slice(2)}`; // generated: no fixed credential in the repo
    fill('tier1@cybersoc.example', password);

    component.submit();

    expect(auth.login).toHaveBeenCalledWith({ email: 'tier1@cybersoc.example', password });
    expect(router.navigateByUrl).toHaveBeenCalledWith('/dashboard');
  });

  it('returns to a safe internal returnUrl after sign-in', async () => {
    queryParams = { returnUrl: '/alerts?severity=HIGH' };
    auth.login.and.returnValue(of(makeUser()));
    await setup();
    fill('a@b.example', 'pw');

    component.submit();

    expect(router.navigateByUrl).toHaveBeenCalledWith('/alerts?severity=HIGH');
  });

  ['https://evil.example', '//evil.example', '/\\evil.example', '/login'].forEach((unsafe) => {
    it(`ignores an unsafe returnUrl (${unsafe}) to prevent open redirects`, async () => {
      queryParams = { returnUrl: unsafe };
      await setup();

      expect(component.returnUrl()).toBe('/dashboard');
    });
  });

  it('shows a generic message for invalid credentials and clears the password', async () => {
    auth.login.and.returnValue(throwError(() => apiError(401)));
    await setup();
    fill('a@b.example', 'wrong');

    component.submit();
    fixture.detectChanges();

    expect(text()).toContain('Invalid email or password.');
    expect(component.form.controls.password.value).toBe('');
    expect(component.form.controls.email.value).toBe('a@b.example');
    expect(text()).withContext('cleared field is not flagged as an error').not.toContain('Password is required.');
    expect(component.submitting).toBeFalse();
  });

  it('shows the server message when rate limited', async () => {
    auth.login.and.returnValue(throwError(() => apiError(429, 'Too many sign-in attempts. Please wait a minute and try again.')));
    await setup();
    fill('a@b.example', 'pw');

    component.submit();
    fixture.detectChanges();

    expect(text()).toContain('Too many sign-in attempts');
  });

  it('ignores double submits while a request is in flight', async () => {
    const pending = new Subject<AuthUser>();
    auth.login.and.returnValue(pending.asObservable());
    await setup();
    fill('a@b.example', 'pw');

    component.submit();
    component.submit();

    expect(auth.login).toHaveBeenCalledTimes(1);
  });

  it('explains why the user was sent back to login', async () => {
    queryParams = { reason: 'expired' };
    await setup();

    expect(text()).toContain('Your session has expired');
  });

  it('skips the form when already signed in', async () => {
    auth.isAuthenticated.and.returnValue(true);
    await setup();

    expect(router.navigateByUrl).toHaveBeenCalledWith('/dashboard');
  });
});

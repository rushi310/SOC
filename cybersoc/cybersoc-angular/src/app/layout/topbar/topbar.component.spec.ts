import { ComponentFixture, TestBed } from '@angular/core/testing';
import { MatButtonModule } from '@angular/material/button';
import { MatIconModule } from '@angular/material/icon';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { ActivatedRoute, Router } from '@angular/router';
import { RouterTestingModule } from '@angular/router/testing';

import { HttpClientTestingModule, HttpTestingController } from '@angular/common/http/testing';

import { environment } from '../../../environments/environment';
import { AuthService } from '../../core/auth/auth.service';
import { SharedModule } from '../../shared/shared.module';
import { FakeAuthService, makeUser } from '../../testing/auth-testing';
import { TopbarComponent } from './topbar.component';

describe('TopbarComponent', () => {
  let fixture: ComponentFixture<TopbarComponent>;
  let auth: FakeAuthService;

  beforeEach(async () => {
    auth = new FakeAuthService();
    await TestBed.configureTestingModule({
      declarations: [TopbarComponent],
      imports: [RouterTestingModule, MatIconModule, MatButtonModule, NoopAnimationsModule, HttpClientTestingModule, SharedModule],
      providers: [{ provide: AuthService, useValue: auth }]
    }).compileComponents();
    fixture = TestBed.createComponent(TopbarComponent);
  });

  it('shows the signed-in user instead of a hard-coded name', () => {
    auth.signIn({ ...makeUser(), displayName: 'Priya Raman', roles: ['SOC_MANAGER'] });
    fixture.detectChanges();

    expect(fixture.nativeElement.textContent).toContain('Priya Raman');
    expect(fixture.componentInstance.roleLabel(auth.currentUser!)).toBe('SOC Manager');
  });

  it('shows the organisation and its environment label from the API', () => {
    auth.signIn(makeUser());
    fixture.detectChanges();
    TestBed.inject(HttpTestingController).expectOne(`${environment.apiBaseUrl}/tenant`)
      .flush({ id: 't-1', slug: 'acme', name: 'Acme Corp', environment: 'STAGING', status: 'ACTIVE' });
    fixture.detectChanges();

    expect(fixture.nativeElement.textContent).toContain('Acme Corp');
    expect(fixture.nativeElement.textContent).toContain('Staging');
    expect(fixture.nativeElement.textContent).not.toContain('Production');
  });

  it('signs out through AuthService and returns to the login page', () => {
    auth.signIn(makeUser());
    const router = TestBed.inject(Router);
    spyOn(router, 'navigate').and.resolveTo(true);

    fixture.componentInstance.logout();

    expect(auth.logoutCalls).toBe(1);
    expect(router.navigate).toHaveBeenCalledWith(['/login'], { queryParams: { reason: 'logged-out' } });
  });

  it('takes the breadcrumb from the deepest route that defines one', () => {
    const route = {
      snapshot: { data: {} },
      firstChild: { snapshot: { data: { breadcrumb: 'Alert Operations' } }, firstChild: { snapshot: { data: {} }, firstChild: null } }
    } as unknown as ActivatedRoute;

    expect(TopbarComponent.deepestBreadcrumb(route)).toBe('Alert Operations');
  });

  it('emits menuToggle from the mobile menu button', () => {
    fixture.detectChanges();
    let toggled = false;
    fixture.componentInstance.menuToggle.subscribe(() => (toggled = true));

    (fixture.nativeElement.querySelector('.menu-button') as HTMLButtonElement).click();

    expect(toggled).toBeTrue();
  });

  it('opens the profile menu, and closes it on Escape or a click outside', () => {
    auth.signIn(makeUser());
    fixture.detectChanges();
    const trigger = fixture.nativeElement.querySelector('.profile-button') as HTMLButtonElement;

    trigger.click();
    fixture.detectChanges();
    expect(trigger.getAttribute('aria-expanded')).toBe('true');
    expect(fixture.nativeElement.querySelector('[role="menu"]').textContent).toContain('Sign out');

    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('[role="menu"]')).toBeNull();

    trigger.click();
    fixture.detectChanges();
    document.body.click();
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('[role="menu"]')).toBeNull();
  });
});

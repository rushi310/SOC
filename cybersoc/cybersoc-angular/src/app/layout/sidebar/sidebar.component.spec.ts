import { HttpClientTestingModule } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { MatIconModule } from '@angular/material/icon';
import { RouterTestingModule } from '@angular/router/testing';

import { AuthService } from '../../core/auth/auth.service';
import { SharedModule } from '../../shared/shared.module';
import { FakeAuthService, makeUser } from '../../testing/auth-testing';
import { SidebarComponent } from './sidebar.component';

describe('SidebarComponent', () => {
  let fixture: ComponentFixture<SidebarComponent>;
  let auth: FakeAuthService;

  const labels = () =>
    Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('.nav-item span:not(.cs-icon)')).map((e) => e.textContent?.trim());

  beforeEach(async () => {
    auth = new FakeAuthService();
    await TestBed.configureTestingModule({
      declarations: [SidebarComponent],
      imports: [RouterTestingModule, MatIconModule, SharedModule, HttpClientTestingModule],
      providers: [{ provide: AuthService, useValue: auth }]
    }).compileComponents();
    fixture = TestBed.createComponent(SidebarComponent);
  });

  it('shows only the sections the user has permission for', () => {
    auth.signIn(makeUser(['dashboard.read', 'alerts.read']));
    fixture.detectChanges();

    expect(labels()).toEqual(['Command Center', 'Alert Operations']);
  });

  it('shows every section to a user with all permissions', () => {
    auth.signIn(makeUser(['dashboard.read', 'alerts.read', 'incidents.read', 'investigations.read', 'intel.read',
      'hunts.read', 'detections.read', 'playbooks.read', 'integrations.read', 'assets.read', 'exposures.read', 'reports.read', 'audit.read']));
    fixture.detectChanges();

    expect(labels().length).toBe(13);
    expect(labels().slice(5)).toEqual(['Threat Hunting', 'Detection Engineering', 'Automation', 'Assets', 'Exposure',
      'Integrations', 'Reports', 'Administration']);
  });

  it('shows Administration to holders of any administration permission', () => {
    auth.signIn(makeUser(['system.read']));
    fixture.detectChanges();

    expect(labels()).toEqual(['Administration']);
  });

  it('emits navigated when a link is clicked (closes the mobile drawer)', () => {
    auth.signIn(makeUser(['dashboard.read']));
    fixture.detectChanges();
    let emitted = false;
    fixture.componentInstance.navigated.subscribe(() => (emitted = true));

    (fixture.nativeElement.querySelector('.nav-item') as HTMLElement).click();

    expect(emitted).toBeTrue();
  });
});

import { Component } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';

import { AuthService } from '../core/auth/auth.service';
import { FakeAuthService, makeUser } from '../testing/auth-testing';
import { HasPermissionDirective } from './directives/has-permission.directive';

@Component({
  template: `
    <button id="assign" *appHasPermission="'alerts.assign'">Assign</button>
    <a id="any" *appHasPermission="['audit.read', 'alerts.read']">Either</a>
    <span id="open" *appHasPermission="[]">Everyone</span>
  `
})
class HostComponent {}

describe('HasPermissionDirective', () => {
  let fixture: ComponentFixture<HostComponent>;
  let auth: FakeAuthService;
  const el = (id: string) => fixture.nativeElement.querySelector(`#${id}`);

  beforeEach(() => {
    auth = new FakeAuthService();
    TestBed.configureTestingModule({
      declarations: [HasPermissionDirective, HostComponent],
      providers: [{ provide: AuthService, useValue: auth }]
    });
    fixture = TestBed.createComponent(HostComponent);
  });

  it('renders only what the user is permitted to see', () => {
    auth.signIn(makeUser(['alerts.read']));
    fixture.detectChanges();

    expect(el('assign')).toBeNull();
    expect(el('any')).not.toBeNull();
    expect(el('open')).not.toBeNull();
  });

  it('re-renders when the signed-in user changes', () => {
    auth.signIn(makeUser(['alerts.assign']));
    fixture.detectChanges();
    expect(el('assign')).not.toBeNull();

    auth.signOut();
    fixture.detectChanges();
    expect(el('assign')).toBeNull();
  });
});

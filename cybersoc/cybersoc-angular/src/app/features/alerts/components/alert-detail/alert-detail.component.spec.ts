import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ReactiveFormsModule } from '@angular/forms';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { ActivatedRoute, convertToParamMap } from '@angular/router';
import { RouterTestingModule } from '@angular/router/testing';
import { of, throwError } from 'rxjs';

import { AuthService } from '../../../../core/auth/auth.service';
import { AssigneeDirectoryService } from '../../../../core/services/assignee-directory.service';
import { SharedModule } from '../../../../shared/shared.module';
import { makeAlert } from '../../../../testing/alert-testing';
import { FakeAuthService, makeUser } from '../../../../testing/auth-testing';
import { AlertDetail } from '../../models/alert.models';
import { AlertsApiService } from '../../services/alerts-api.service';
import { AlertDetailComponent } from './alert-detail.component';

describe('AlertDetailComponent', () => {
  let fixture: ComponentFixture<AlertDetailComponent>;
  let api: jasmine.SpyObj<AlertsApiService>;
  let current: AlertDetail;

  async function setup(alert: AlertDetail, permissions = ['alerts.read', 'alerts.assign', 'alerts.close']): Promise<void> {
    current = alert;
    api = jasmine.createSpyObj<AlertsApiService>('AlertsApiService',
      ['get', 'events', 'start', 'close', 'assign', 'escalate', 'reopen', 'comment', 'indicators']);
    api.get.and.callFake(() => of(current));
    api.events.and.returnValue(of([{ id: 'e-1', type: 'STATUS_CHANGED', actorId: 'u', actorName: 'Jordan', fromValue: 'NEW',
      toValue: 'IN_PROGRESS', note: null, createdAt: '2026-11-27T10:00:00Z' }]));
    const auth = new FakeAuthService();
    api.indicators.and.returnValue(of([{ id: 'ioc-1', type: 'IP_ADDRESS', value: '203.0.113.45', reputation: 88,
      verdict: 'MALICIOUS', status: 'ACTIVE', tlp: 'AMBER', match: 'SOURCE_IP' }]));
    auth.signIn(makeUser(permissions));
    await TestBed.configureTestingModule({
      declarations: [AlertDetailComponent],
      imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, MatFormFieldModule,
        MatInputModule, MatSelectModule, MatIconModule],
      providers: [
        { provide: AlertsApiService, useValue: api },
        { provide: AuthService, useValue: auth },
        { provide: AssigneeDirectoryService, useValue: { assignees: () => of([{ id: 'u-2', displayName: 'Sam' }]) } },
        { provide: ActivatedRoute, useValue: { paramMap: of(convertToParamMap({ id: alert.id })) } }
      ]
    }).compileComponents();
    fixture = TestBed.createComponent(AlertDetailComponent);
    fixture.detectChanges();
  }

  const text = () => (fixture.nativeElement as HTMLElement).textContent ?? '';
  const buttons = () => Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('button')).map((b) => b.textContent?.trim());

  it('renders facts, history and only the actions the API allows', async () => {
    await setup(makeAlert({ allowedActions: ['ASSIGN', 'START', 'COMMENT'] }));

    expect(text()).toContain('Suspicious PowerShell');
    expect(text()).toContain('Status new → in progress');
    expect(buttons()).toContain('Start triage');
    expect(buttons()).not.toContain('Close alert');
    expect(buttons()).not.toContain('Reopen');
  });

  it('shows no actions to a read-only user', async () => {
    await setup(makeAlert({ allowedActions: [] }));

    expect(buttons().filter((b) => b && b !== 'arrow_back Alert queue')).toEqual([]);
  });

  it('starts triage and reloads the alert', async () => {
    await setup(makeAlert());
    api.start.and.callFake(() => {
      current = makeAlert({ status: 'IN_PROGRESS', version: 4 });
      return of(current);
    });

    fixture.componentInstance.start(current);
    fixture.detectChanges();

    expect(api.start).toHaveBeenCalled();
    expect(api.get).toHaveBeenCalledTimes(2);
  });

  it('requires a disposition before closing', async () => {
    await setup(makeAlert());

    fixture.componentInstance.close(current);

    expect(api.close).not.toHaveBeenCalled();
    fixture.componentInstance.closeForm.setValue({ disposition: 'TRUE_POSITIVE', note: ' confirmed ' });
    api.close.and.returnValue(of(makeAlert({ status: 'CLOSED' })));
    fixture.componentInstance.close(current);
    expect(api.close).toHaveBeenCalledWith(current, 'TRUE_POSITIVE', 'confirmed');
  });

  it('reloads and explains when a colleague changed the alert meanwhile', async () => {
    await setup(makeAlert());
    api.start.and.returnValue(throwError(() => ({
      status: 409, code: 'CONCURRENT_MODIFICATION', message: 'This record was changed by someone else.', fieldErrors: []
    })));

    fixture.componentInstance.start(current);
    fixture.detectChanges();

    expect(text()).toContain('changed by someone else');
    expect(api.get).toHaveBeenCalledTimes(2);
  });

  it('shows matching threat intelligence only to users who can read intel', async () => {
    await setup(makeAlert(), ['alerts.read', 'intel.read']);

    expect(api.indicators).toHaveBeenCalled();
    expect(text()).toContain('Threat intelligence');
    expect(text()).toContain('203.0.113.45');
    expect(text()).toContain('Matches source IP');
  });

  it('does not ask for threat intelligence without intel.read', async () => {
    await setup(makeAlert(), ['alerts.read']);

    expect(api.indicators).not.toHaveBeenCalled();
    expect(text()).not.toContain('Threat intelligence');
  });
});

import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ReactiveFormsModule } from '@angular/forms';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatTooltipModule } from '@angular/material/tooltip';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { of } from 'rxjs';

import { AuthService } from '../../../../core/auth/auth.service';
import { SharedModule } from '../../../../shared/shared.module';
import { FakeAuthService, makeUser } from '../../../../testing/auth-testing';
import { makeIncident } from '../../../../testing/incident-testing';
import { ContainmentAction, IncidentDetail } from '../../models/incident.models';
import { IncidentsApiService } from '../../services/incidents-api.service';
import { IncidentContainmentComponent } from './incident-containment.component';

function action(overrides: Partial<ContainmentAction> = {}): ContainmentAction {
  return {
    id: 'c-1', actionType: 'ISOLATE_HOST', target: 'fin-ws-042', reason: 'Encrypting shares', status: 'PENDING_APPROVAL',
    requestedById: 'someone-else', requestedByName: 'Sam', requestedAt: '2026-11-27T10:00:00Z', decidedById: null,
    decidedByName: null, decidedAt: null, decisionNote: null, executedByName: null, executedAt: null,
    executionResult: null, simulated: true, version: 0, ...overrides
  };
}

describe('IncidentContainmentComponent', () => {
  let fixture: ComponentFixture<IncidentContainmentComponent>;
  let api: jasmine.SpyObj<IncidentsApiService>;

  async function setup(incident: IncidentDetail, actions: ContainmentAction[]): Promise<void> {
    api = jasmine.createSpyObj<IncidentsApiService>('IncidentsApiService',
      ['containment', 'requestContainment', 'decideContainment', 'executeContainment', 'cancelContainment']);
    api.containment.and.returnValue(of(actions));
    const auth = new FakeAuthService();
    auth.signIn(makeUser(['incidents.read'])); // makeUser id is 'u-1'
    await TestBed.configureTestingModule({
      declarations: [IncidentContainmentComponent],
      imports: [SharedModule, ReactiveFormsModule, NoopAnimationsModule, MatFormFieldModule, MatInputModule,
        MatSelectModule, MatTooltipModule],
      providers: [{ provide: IncidentsApiService, useValue: api }, { provide: AuthService, useValue: auth }]
    }).compileComponents();
    fixture = TestBed.createComponent(IncidentContainmentComponent);
    fixture.componentInstance.incident = incident;
    fixture.detectChanges();
  }

  const approver = makeIncident({ capabilities: { update: true, contain: false, approveContainment: true } });
  const button = (label: string) => Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('button'))
    .find((b) => b.textContent?.trim() === label) as HTMLButtonElement | undefined;

  it('always labels execution as simulated', async () => {
    await setup(approver, []);

    expect((fixture.nativeElement as HTMLElement).textContent).toContain('SIMULATED');
  });

  it('lets an approver decide on someone else\'s request', async () => {
    await setup(approver, [action()]);
    api.decideContainment.and.returnValue(of(action({ status: 'APPROVED' })));

    button('Approve')?.click();

    expect(api.decideContainment).toHaveBeenCalledWith('i-1', 'c-1', 'approve', '');
  });

  it('disables approval of the approver\'s own request (four-eyes)', async () => {
    await setup(approver, [action({ requestedById: 'u-1' })]);

    expect(button('Approve')?.disabled).toBeTrue();
    expect(button('Reject')?.disabled).toBeTrue();
  });

  it('needs a note to reject', async () => {
    await setup(approver, [action()]);

    fixture.componentInstance.decide(action(), 'reject');
    fixture.detectChanges();

    expect(api.decideContainment).not.toHaveBeenCalled();
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Enter a decision note');
  });

  it('offers execution of approved actions only to responders', async () => {
    const responder = makeIncident({ capabilities: { update: true, contain: true, approveContainment: false } });
    await setup(responder, [action({ status: 'APPROVED', decidedById: 'm', decidedByName: 'Priya' })]);

    expect(button('Execute')).toBeDefined();
    expect(button('Approve')).toBeUndefined();
  });
});

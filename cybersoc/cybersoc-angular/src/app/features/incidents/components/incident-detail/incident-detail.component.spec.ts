import { NO_ERRORS_SCHEMA } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ReactiveFormsModule } from '@angular/forms';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatTabsModule } from '@angular/material/tabs';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { ActivatedRoute, convertToParamMap } from '@angular/router';
import { RouterTestingModule } from '@angular/router/testing';
import { Subject, of } from 'rxjs';

import { AssigneeDirectoryService } from '../../../../core/services/assignee-directory.service';
import { SharedModule } from '../../../../shared/shared.module';
import { makeIncident } from '../../../../testing/incident-testing';
import { IncidentDetail } from '../../models/incident.models';
import { IncidentsApiService } from '../../services/incidents-api.service';
import { IncidentDetailComponent } from './incident-detail.component';

describe('IncidentDetailComponent', () => {
  let fixture: ComponentFixture<IncidentDetailComponent>;
  let api: jasmine.SpyObj<IncidentsApiService>;
  let current: IncidentDetail;

  async function setup(incident: IncidentDetail): Promise<void> {
    current = incident;
    api = jasmine.createSpyObj<IncidentsApiService>('IncidentsApiService', ['get', 'transition', 'update', 'assign']);
    api.get.and.callFake(() => of(current));
    await TestBed.configureTestingModule({
      declarations: [IncidentDetailComponent],
      imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, MatTabsModule,
        MatFormFieldModule, MatInputModule, MatSelectModule],
      providers: [
        { provide: IncidentsApiService, useValue: api },
        { provide: AssigneeDirectoryService, useValue: { assignees: () => of([]) } },
        { provide: ActivatedRoute, useValue: { paramMap: of(convertToParamMap({ id: incident.id })) } }
      ],
      schemas: [NO_ERRORS_SCHEMA] // the tab components have their own specs
    }).compileComponents();
    fixture = TestBed.createComponent(IncidentDetailComponent);
    fixture.detectChanges();
  }

  const el = () => fixture.nativeElement as HTMLElement;
  const buttonLabels = () => Array.from(el().querySelectorAll('.lifecycle button')).map((b) => b.textContent?.trim());

  it('offers exactly the transitions the API allows', async () => {
    await setup(makeIncident({ allowedTransitions: ['CONTAINED', 'IN_REVIEW'] }));

    expect(buttonLabels()).toEqual(['Contained', 'In review']);
    expect(el().textContent).toContain('INC-000001');
  });

  it('shows no lifecycle or edit controls without incidents.update', async () => {
    await setup(makeIncident({ allowedTransitions: [], capabilities: { update: false, contain: false, approveContainment: false } }));

    expect(buttonLabels()).toEqual([]);
    expect(el().textContent).not.toContain('Save classification');
  });

  it('requires a resolution summary to close, then sends it', async () => {
    await setup(makeIncident({ status: 'IN_REVIEW', allowedTransitions: ['CLOSED', 'INVESTIGATING'] }));
    const component = fixture.componentInstance;
    api.transition.and.returnValue(of(makeIncident({ status: 'CLOSED' })));

    component.chooseTransition('CLOSED');
    component.confirmTransition(current);
    expect(api.transition).not.toHaveBeenCalled();

    component.transitionForm.setValue({ note: '', resolutionSummary: ' Host rebuilt ' });
    component.confirmTransition(current);
    expect(api.transition).toHaveBeenCalledWith(current, 'CLOSED', '', 'Host rebuilt');
  });

  it('keeps the workspace on screen while reloading after an action', async () => {
    await setup(makeIncident());
    const pending = new Subject<IncidentDetail>();
    api.get.and.returnValue(pending);

    fixture.componentInstance.reload();
    fixture.detectChanges();

    expect(el().querySelector('mat-tab-group')).not.toBeNull(); // no spinner replacing the tabs
    pending.next(makeIncident({ title: 'Renamed' }));
    fixture.detectChanges();
    expect(el().textContent).toContain('Renamed');
  });

  it('flags a breached SLA', async () => {
    await setup(makeIncident({ slaBreached: true }));

    expect(el().textContent).toContain('breached');
  });
});

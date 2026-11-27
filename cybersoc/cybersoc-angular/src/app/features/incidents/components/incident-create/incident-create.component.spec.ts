import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ReactiveFormsModule } from '@angular/forms';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { ActivatedRoute, Router, convertToParamMap } from '@angular/router';
import { RouterTestingModule } from '@angular/router/testing';
import { of } from 'rxjs';

import { AssigneeDirectoryService } from '../../../../core/services/assignee-directory.service';
import { SharedModule } from '../../../../shared/shared.module';
import { makeIncident } from '../../../../testing/incident-testing';
import { IncidentsApiService } from '../../services/incidents-api.service';
import { IncidentCreateComponent } from './incident-create.component';

describe('IncidentCreateComponent', () => {
  const A1 = '11111111-1111-4111-8111-111111111111';
  const A2 = '22222222-2222-4222-8222-222222222222';
  let fixture: ComponentFixture<IncidentCreateComponent>;
  let api: jasmine.SpyObj<IncidentsApiService>;
  let router: Router;

  beforeEach(async () => {
    api = jasmine.createSpyObj<IncidentsApiService>('IncidentsApiService', ['create']);
    await TestBed.configureTestingModule({
      declarations: [IncidentCreateComponent],
      imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, MatFormFieldModule,
        MatInputModule, MatSelectModule],
      providers: [
        { provide: IncidentsApiService, useValue: api },
        { provide: AssigneeDirectoryService, useValue: { assignees: () => of([]) } },
        { provide: ActivatedRoute, useValue: { snapshot: { queryParamMap: convertToParamMap({ alerts: `${A1},not-an-id,${A2}` }) } } }
      ]
    }).compileComponents();
    router = TestBed.inject(Router);
    spyOn(router, 'navigate').and.resolveTo(true);
    fixture = TestBed.createComponent(IncidentCreateComponent);
    fixture.detectChanges();
  });

  it('takes only valid alert ids from the URL', () => {
    expect(fixture.componentInstance.alertIds).toEqual([A1, A2]);
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('2 selected alert(s) will be linked');
  });

  it('does not submit an incomplete form', () => {
    fixture.componentInstance.submit();

    expect(api.create).not.toHaveBeenCalled();
  });

  it('creates the incident with the selected alerts and opens it', () => {
    api.create.and.returnValue(of(makeIncident({ id: 'new-1' })));
    fixture.componentInstance.form.setValue({ title: ' Ransomware ', description: '', severity: 'CRITICAL', category: 'MALWARE', assigneeId: '' });

    fixture.componentInstance.submit();

    expect(api.create).toHaveBeenCalledWith({ title: 'Ransomware', description: '', severity: 'CRITICAL', category: 'MALWARE',
      assigneeId: null, alertIds: [A1, A2] });
    expect(router.navigate).toHaveBeenCalledWith(['/incidents', 'new-1']);
  });
});

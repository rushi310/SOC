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
import { of, throwError } from 'rxjs';

import { AssigneeDirectoryService } from '../../../../core/services/assignee-directory.service';
import { SharedModule } from '../../../../shared/shared.module';
import { makeInvestigation } from '../../../../testing/investigation-testing';
import { InvestigationDetail } from '../../models/investigation.models';
import { InvestigationsApiService } from '../../services/investigations-api.service';
import { InvestigationDetailComponent } from './investigation-detail.component';

describe('InvestigationDetailComponent', () => {
  let fixture: ComponentFixture<InvestigationDetailComponent>;
  let api: jasmine.SpyObj<InvestigationsApiService>;
  let current: InvestigationDetail;

  async function setup(investigation: InvestigationDetail): Promise<void> {
    current = investigation;
    api = jasmine.createSpyObj<InvestigationsApiService>('InvestigationsApiService', ['get', 'transition', 'update', 'assign']);
    api.get.and.callFake(() => of(current));
    await TestBed.configureTestingModule({
      declarations: [InvestigationDetailComponent],
      imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, MatTabsModule,
        MatFormFieldModule, MatInputModule, MatSelectModule],
      providers: [
        { provide: InvestigationsApiService, useValue: api },
        { provide: AssigneeDirectoryService, useValue: { assignees: () => of([]) } },
        { provide: ActivatedRoute, useValue: { paramMap: of(convertToParamMap({ id: investigation.id })) } }
      ],
      schemas: [NO_ERRORS_SCHEMA] // tab components are tested on their own
    }).compileComponents();
    fixture = TestBed.createComponent(InvestigationDetailComponent);
    fixture.detectChanges();
  }

  const el = () => fixture.nativeElement as HTMLElement;
  const buttonLabels = () => Array.from(el().querySelectorAll('.lifecycle button')).map((b) => b.textContent?.trim());

  it('offers exactly the transitions the API allows', async () => {
    await setup(makeInvestigation({ allowedTransitions: ['ON_HOLD', 'CONCLUDED'] }));

    expect(buttonLabels()).toEqual(['On hold', 'Concluded']);
    expect(el().textContent).toContain('INV-000001');
    expect(el().textContent).toContain('C2 or updater?');
  });

  it('labels the way back from a concluded investigation "Reopen" and shows the verdict', async () => {
    await setup(makeInvestigation({ status: 'CONCLUDED', verdict: 'MALICIOUS', conclusion: 'C2 confirmed',
      allowedTransitions: ['ACTIVE'] }));

    expect(buttonLabels()).toEqual(['Reopen']);
    expect(el().textContent).toContain('Verdict: Malicious');
    expect(el().textContent).not.toContain('Save details'); // read-only while concluded
  });

  it('requires a verdict and a conclusion before concluding', async () => {
    await setup(makeInvestigation());
    fixture.componentInstance.chooseTransition('CONCLUDED');
    fixture.detectChanges();

    fixture.componentInstance.confirmTransition(current);
    expect(api.transition).not.toHaveBeenCalled();

    fixture.componentInstance.transitionForm.setValue({ verdict: 'BENIGN', conclusion: ' Approved change ', note: '' });
    api.transition.and.returnValue(of(makeInvestigation({ status: 'CONCLUDED' })));
    fixture.componentInstance.confirmTransition(current);

    expect(api.transition).toHaveBeenCalledWith(current, 'CONCLUDED', { verdict: 'BENIGN', conclusion: 'Approved change', note: '' });
    expect(fixture.componentInstance.pendingTransition).toBeNull();
  });

  it('hides every editing control without investigations.manage', async () => {
    await setup(makeInvestigation({ allowedTransitions: [], capabilities: { manage: false, promote: false } }));

    expect(buttonLabels()).toEqual([]);
    expect(el().textContent).not.toContain('Save owner');
  });

  it('reloads after a version conflict so the analyst sees the latest state', async () => {
    await setup(makeInvestigation());
    api.update.and.returnValue(throwError(() => ({ status: 409, code: 'CONCURRENT_MODIFICATION', message: 'changed', fieldErrors: [] })));
    const before = api.get.calls.count();

    fixture.componentInstance.saveDetails(current);
    fixture.detectChanges();

    expect(api.get.calls.count()).toBe(before + 1);
    expect(el().querySelector('.cs-error')?.textContent).toContain('changed');
  });
});

import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ReactiveFormsModule } from '@angular/forms';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { RouterTestingModule } from '@angular/router/testing';
import { of } from 'rxjs';

import { SharedModule } from '../../../../shared/shared.module';
import { makeInvestigation } from '../../../../testing/investigation-testing';
import { LinkedRecord } from '../../models/investigation.models';
import { InvestigationsApiService, LinkKind } from '../../services/investigations-api.service';
import { InvestigationLinksComponent } from './investigation-links.component';

const alert: LinkedRecord = {
  id: 'a-1', reference: 'ALT-000123', title: 'Beacon', severity: 'HIGH', status: 'NEW', linkedByName: 'Sam',
  linkedAt: '2026-11-27T10:00:00Z'
};

describe('InvestigationLinksComponent', () => {
  let fixture: ComponentFixture<InvestigationLinksComponent>;
  let api: jasmine.SpyObj<InvestigationsApiService>;

  beforeEach(async () => {
    api = jasmine.createSpyObj<InvestigationsApiService>('InvestigationsApiService', ['linked', 'link', 'unlink', 'findByReference', 'indicators', 'findIndicator', 'linkIndicators']);
    api.indicators.and.returnValue(of([]));
    api.linked.and.callFake((_: string, kind: LinkKind) => of(kind === 'alerts' ? [alert] : []));
    await TestBed.configureTestingModule({
      declarations: [InvestigationLinksComponent],
      imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, MatFormFieldModule,
        MatInputModule, MatIconModule, MatSelectModule],
      providers: [{ provide: InvestigationsApiService, useValue: api }]
    }).compileComponents();
    fixture = TestBed.createComponent(InvestigationLinksComponent);
    fixture.componentInstance.investigation = makeInvestigation();
    fixture.detectChanges();
  });

  const el = () => fixture.nativeElement as HTMLElement;

  it('shows linked alerts and incidents in their own groups', () => {
    expect(el().textContent).toContain('Alerts (1)');
    expect(el().textContent).toContain('ALT-000123');
    expect(el().textContent).toContain('No incidents linked yet.');
  });

  it('routes a reference to the right API by its prefix', () => {
    api.findByReference.and.returnValue(of({ id: 'i-1', reference: 'INC-000045' }));
    api.link.and.returnValue(of([]));
    fixture.componentInstance.form.setValue({ reference: 'inc-000045' });

    fixture.componentInstance.link();

    expect(api.findByReference).toHaveBeenCalledWith('incidents', 'INC-000045');
    expect(api.link).toHaveBeenCalledWith('v-1', 'incidents', ['i-1']);
  });

  it('says so when no record has that reference, without linking anything', () => {
    api.findByReference.and.returnValue(of(null));
    fixture.componentInstance.form.setValue({ reference: 'ALT-999999' });

    fixture.componentInstance.link();
    fixture.detectChanges();

    expect(api.link).not.toHaveBeenCalled();
    expect(el().textContent).toContain('Nothing with reference ALT-999999 was found.');
  });

  it('links an existing indicator by its value and explains when there is none', () => {
    api.findIndicator.and.returnValues(of({ id: 'ioc-1' }), of(null));
    api.linkIndicators.and.returnValue(of([]));

    fixture.componentInstance.indicatorForm.setValue({ type: 'DOMAIN', value: ' cdn-update[.]example ' });
    fixture.componentInstance.linkIndicator();
    expect(api.findIndicator).toHaveBeenCalledWith('DOMAIN', ' cdn-update[.]example ');
    expect(api.linkIndicators).toHaveBeenCalledWith('v-1', ['ioc-1']);

    fixture.componentInstance.indicatorForm.setValue({ type: 'IP_ADDRESS', value: '192.0.2.1' });
    fixture.componentInstance.linkIndicator();
    fixture.detectChanges();
    expect(el().textContent).toContain('No indicator for 192.0.2.1.');
  });

  it('rejects text that is not a reference', () => {
    fixture.componentInstance.form.setValue({ reference: 'drop table' });

    fixture.componentInstance.link();

    expect(api.findByReference).not.toHaveBeenCalled();
  });
});

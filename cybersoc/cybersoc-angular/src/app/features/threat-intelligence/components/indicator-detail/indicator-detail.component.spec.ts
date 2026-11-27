import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ReactiveFormsModule } from '@angular/forms';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { MatTabsModule } from '@angular/material/tabs';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { ActivatedRoute, convertToParamMap } from '@angular/router';
import { RouterTestingModule } from '@angular/router/testing';
import { of } from 'rxjs';

import { SharedModule } from '../../../../shared/shared.module';
import { makeIndicator } from '../../../../testing/intel-testing';
import { EnrichmentResult, IndicatorDetail } from '../../models/intel.models';
import { IntelApiService } from '../../services/intel-api.service';
import { IndicatorDetailComponent, statusActions } from './indicator-detail.component';

const result = (provider: string, createdAt: string): EnrichmentResult => ({
  id: provider + createdAt, provider, verdict: 'MALICIOUS', score: 80, summary: 'SIMULATED: listed', details: {},
  simulated: true, requestedByName: 'Ira', createdAt
});

describe('IndicatorDetailComponent', () => {
  let fixture: ComponentFixture<IndicatorDetailComponent>;
  let api: jasmine.SpyObj<IntelApiService>;
  let current: IndicatorDetail;

  async function setup(indicator: IndicatorDetail): Promise<void> {
    current = indicator;
    api = jasmine.createSpyObj<IntelApiService>('IntelApiService', ['indicator', 'enrichments', 'indicatorAlerts',
      'indicatorInvestigations', 'indicatorReports', 'actors', 'campaigns', 'enrich', 'score', 'changeStatus']);
    api.indicator.and.callFake(() => of(current));
    api.enrichments.and.returnValue(of([result('SIM-Reputation', '2026-11-27T12:00:00Z'),
      result('SIM-GeoIP', '2026-11-27T12:00:00Z'), result('SIM-Reputation', '2026-11-26T12:00:00Z')]));
    api.indicatorAlerts.and.returnValue(of([]));
    api.indicatorInvestigations.and.returnValue(of([]));
    api.indicatorReports.and.returnValue(of([]));
    api.actors.and.returnValue(of([]));
    api.campaigns.and.returnValue(of([]));
    await TestBed.configureTestingModule({
      declarations: [IndicatorDetailComponent],
      imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, MatTabsModule,
        MatFormFieldModule, MatInputModule, MatSelectModule, MatIconModule],
      providers: [
        { provide: IntelApiService, useValue: api },
        { provide: ActivatedRoute, useValue: { paramMap: of(convertToParamMap({ id: indicator.id })) } }
      ]
    }).compileComponents();
    fixture = TestBed.createComponent(IndicatorDetailComponent);
    fixture.detectChanges();
  }

  const text = () => (fixture.nativeElement as HTMLElement).textContent ?? '';

  it('labels enrichment as simulated and shows the latest result per provider', async () => {
    await setup(makeIndicator());

    expect(text()).toContain('All enrichment providers are SIMULATED');
    expect(text()).toContain('Enrichment (2)');
    expect(text()).toContain('3 results in the history (1 older)');
    expect(text()).toContain('Not scored yet');
  });

  it('reports whether enrichment changed the score or kept a pinned analyst score', async () => {
    await setup(makeIndicator({ scoreSource: 'ANALYST', reputation: 10, confidence: 90, verdict: 'BENIGN' }));
    api.enrich.and.returnValue(of({ indicator: current, results: [], scoreApplied: false }));

    fixture.componentInstance.enrich(current);
    fixture.detectChanges();

    expect(text()).toContain('The analyst score is pinned, so it was kept.');
    expect(text()).toContain('Use enrichment score');
  });

  it('offers no curation controls without intel.manage', async () => {
    await setup(makeIndicator({ capabilities: { manage: false } }));

    expect(text()).not.toContain('Enrich now');
    expect(text()).not.toContain('Pin score');
    expect(text()).not.toContain('Save details');
  });

  it('offers the status changes that make sense for each status', () => {
    expect(statusActions('ACTIVE').map((a) => a.target)).toEqual(['REVOKED', 'EXPIRED']);
    expect(statusActions('REVOKED').map((a) => a.label)).toEqual(['Reinstate']);
    expect(statusActions('EXPIRED').map((a) => a.target)).toEqual(['ACTIVE', 'REVOKED']);
  });
});

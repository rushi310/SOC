import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ReactiveFormsModule } from '@angular/forms';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatSelectModule } from '@angular/material/select';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { ActivatedRoute, convertToParamMap } from '@angular/router';
import { RouterTestingModule } from '@angular/router/testing';
import { of } from 'rxjs';

import { SharedModule } from '../../../../shared/shared.module';
import { makeReport } from '../../../../testing/intel-testing';
import { ReportDetail } from '../../models/intel.models';
import { IntelApiService } from '../../services/intel-api.service';
import { ReportDetailComponent } from './report-detail.component';

describe('ReportDetailComponent', () => {
  let fixture: ComponentFixture<ReportDetailComponent>;
  let api: jasmine.SpyObj<IntelApiService>;

  async function setup(id: string, report: ReportDetail | null): Promise<void> {
    api = jasmine.createSpyObj<IntelApiService>('IntelApiService',
      ['report', 'reportIndicators', 'actors', 'campaigns', 'createReport', 'updateReport', 'publishReport']);
    if (report) {
      api.report.and.returnValue(of(report));
    }
    api.reportIndicators.and.returnValue(of([]));
    api.actors.and.returnValue(of([]));
    api.campaigns.and.returnValue(of([]));
    await TestBed.configureTestingModule({
      declarations: [ReportDetailComponent],
      imports: [SharedModule, ReactiveFormsModule, RouterTestingModule, NoopAnimationsModule, MatFormFieldModule,
        MatInputModule, MatSelectModule, MatIconModule],
      providers: [
        { provide: IntelApiService, useValue: api },
        { provide: ActivatedRoute, useValue: { paramMap: of(convertToParamMap({ id })) } }
      ]
    }).compileComponents();
    fixture = TestBed.createComponent(ReportDetailComponent);
    fixture.detectChanges();
  }

  const el = () => fixture.nativeElement as HTMLElement;

  it('starts an empty draft at /reports/new without calling the API', async () => {
    await setup('new', null);

    expect(api.report).not.toHaveBeenCalled();
    expect(el().textContent).toContain('New report');
    expect(el().textContent).toContain('Create draft');
  });

  it('a published report is read-only for everyone', async () => {
    await setup('r-1', makeReport({ status: 'PUBLISHED', publishedAt: '2026-11-27T11:00:00Z' }));

    expect(el().querySelector('textarea')).toBeNull();
    expect(Array.from(el().querySelectorAll('button')).some((b) => b.textContent?.includes('Publish'))).toBeFalse();
    expect(el().textContent).toContain('Invoice lures');
  });

  it('refuses to publish unsaved edits', async () => {
    await setup('r-1', makeReport());
    const report = makeReport();
    fixture.componentInstance.form.controls.body.setValue('changed');
    fixture.componentInstance.form.markAsDirty();

    fixture.componentInstance.publish(report);
    fixture.detectChanges();

    expect(api.publishReport).not.toHaveBeenCalled();
    expect(el().textContent).toContain('Save your changes before publishing.');
  });

  it('readers without intel.manage see a draft-free, read-only view', async () => {
    await setup('r-1', makeReport({ status: 'PUBLISHED', capabilities: { manage: false } }));

    expect(fixture.componentInstance.editable(makeReport({ capabilities: { manage: false } }))).toBeFalse();
    expect(el().querySelector('form')).toBeNull();
  });
});

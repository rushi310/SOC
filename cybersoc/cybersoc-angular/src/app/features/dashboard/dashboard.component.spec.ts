import { NO_ERRORS_SCHEMA } from '@angular/core';
import { HttpClientTestingModule } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';

import { DashboardComponent } from './dashboard.component';
import { DashboardService } from './services/dashboard.service';

describe('DashboardComponent', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      declarations: [DashboardComponent],
      imports: [HttpClientTestingModule],
      schemas: [NO_ERRORS_SCHEMA]
    }).compileComponents();
  });

  it('the Refresh button reloads every widget through the shared DashboardService', () => {
    const fixture = TestBed.createComponent(DashboardComponent);
    fixture.detectChanges();
    const service = fixture.debugElement.injector.get(DashboardService);
    let emissions = 0;
    service.refresh$.subscribe(() => emissions++);

    (fixture.nativeElement.querySelector('button') as HTMLButtonElement).click();

    expect(emissions).toBe(2); // initial + click
  });

  it('lays out all seven widgets', () => {
    const fixture = TestBed.createComponent(DashboardComponent);
    fixture.detectChanges();
    const html = (fixture.nativeElement as HTMLElement).innerHTML;

    ['app-security-overview', 'app-alert-trend', 'app-severity-distribution', 'app-live-alert-monitoring',
      'app-analyst-workload', 'app-recent-incidents', 'app-integration-health']
      .forEach((tag) => expect(html).toContain(tag));
  });
});

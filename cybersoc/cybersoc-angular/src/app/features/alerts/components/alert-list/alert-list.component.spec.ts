import { ComponentFixture, TestBed } from '@angular/core/testing';
import { MatIconModule } from '@angular/material/icon';
import { MatPaginatorModule } from '@angular/material/paginator';
import { MatSortModule } from '@angular/material/sort';
import { MatTableModule } from '@angular/material/table';
import { NoopAnimationsModule } from '@angular/platform-browser/animations';
import { of, throwError } from 'rxjs';

import { SecurityAlert } from '../../models/alert.model';
import { AlertService } from '../../services/alert.service';
import { AlertListComponent } from './alert-list.component';

const ALERTS: SecurityAlert[] = [
  {
    id: 'ALT-1', title: 'Brute force login', description: '', severity: 'Critical', status: 'New',
    sourceIp: '192.168.1.5', destinationIp: '10.0.0.1', source: 'SIEM', assignedTo: 'Unassigned',
    createdAt: new Date('2026-01-01T10:00:00Z')
  },
  {
    id: 'ALT-2', title: 'PowerShell execution', description: '', severity: 'High', status: 'In Progress',
    sourceIp: '192.168.1.6', destinationIp: '10.0.0.2', source: 'EDR', assignedTo: 'Analyst',
    createdAt: new Date('2026-01-02T10:00:00Z')
  },
  {
    id: 'ALT-3', title: 'Port scan', description: '', severity: 'Low', status: 'Closed',
    sourceIp: '172.16.0.9', destinationIp: '10.0.0.3', source: 'IDS', assignedTo: 'Analyst',
    createdAt: new Date('2026-01-03T10:00:00Z')
  }
];

describe('AlertListComponent', () => {
  let fixture: ComponentFixture<AlertListComponent>;
  let component: AlertListComponent;
  let alertService: jasmine.SpyObj<AlertService>;

  async function setup(): Promise<void> {
    await TestBed.configureTestingModule({
      declarations: [AlertListComponent],
      imports: [MatTableModule, MatPaginatorModule, MatSortModule, MatIconModule, NoopAnimationsModule],
      providers: [{ provide: AlertService, useValue: alertService }]
    }).compileComponents();

    fixture = TestBed.createComponent(AlertListComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  }

  function setSelect(label: string, value: string): void {
    const select: HTMLSelectElement = fixture.nativeElement.querySelector(`select[aria-label="${label}"]`);
    select.value = value;
    select.dispatchEvent(new Event('change'));
    fixture.detectChanges();
  }

  beforeEach(() => {
    alertService = jasmine.createSpyObj<AlertService>('AlertService', ['getAlerts']);
  });

  it('loads alerts from AlertService and shows the total count', async () => {
    alertService.getAlerts.and.returnValue(of(ALERTS));
    await setup();

    expect(component.isLoading).toBeFalse();
    expect(component.filteredCount).toBe(3);
    expect(fixture.nativeElement.querySelectorAll('tr.mat-row').length).toBe(3);
  });

  it('filters by search text across title, ID and IP address', async () => {
    alertService.getAlerts.and.returnValue(of(ALERTS));
    await setup();

    const input: HTMLInputElement = fixture.nativeElement.querySelector('input[aria-label="Search alerts"]');
    input.value = '172.16';
    input.dispatchEvent(new Event('input'));
    fixture.detectChanges();

    expect(component.dataSource.filteredData.map((a) => a.id)).toEqual(['ALT-3']);
  });

  it('combines severity and status filters', async () => {
    alertService.getAlerts.and.returnValue(of(ALERTS));
    await setup();

    setSelect('Filter by severity', 'High');
    expect(component.filteredCount).toBe(1);

    setSelect('Filter by status', 'Closed');
    expect(component.filteredCount).toBe(0);
    expect(fixture.nativeElement.textContent).toContain('No alerts match the current filters.');
  });

  it('shows an error state with retry when loading fails', async () => {
    alertService.getAlerts.and.returnValue(throwError(() => new Error('boom')));
    await setup();

    expect(component.loadError).toBeTrue();
    expect(fixture.nativeElement.textContent).toContain('Alerts could not be loaded.');

    alertService.getAlerts.and.returnValue(of(ALERTS));
    (fixture.nativeElement.querySelector('.retry-link') as HTMLButtonElement).click();
    fixture.detectChanges();

    expect(component.loadError).toBeFalse();
    expect(component.filteredCount).toBe(3);
  });
});

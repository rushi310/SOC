import { AfterViewInit, Component, OnDestroy, OnInit, ViewChild } from '@angular/core';
import { MatPaginator } from '@angular/material/paginator';
import { MatSort } from '@angular/material/sort';
import { MatTableDataSource } from '@angular/material/table';
import { Subject, takeUntil } from 'rxjs';

import { AlertSeverity, AlertStatus, SecurityAlert } from '../../models/alert.model';
import { AlertService } from '../../services/alert.service';

/** Shape of the combined filter state; serialised into MatTableDataSource.filter. */
interface AlertFilter {
  search: string;
  severity: AlertSeverity | 'All';
  status: AlertStatus | 'All';
}

@Component({
  selector: 'app-alert-list',
  templateUrl: './alert-list.component.html',
  styleUrls: ['./alert-list.component.scss']
})
export class AlertListComponent implements OnInit, AfterViewInit, OnDestroy {
  readonly displayedColumns: string[] = [
    'id',
    'title',
    'severity',
    'status',
    'sourceIp',
    'source',
    'assignedTo',
    'createdAt'
  ];

  readonly dataSource = new MatTableDataSource<SecurityAlert>([]);
  isLoading = true;
  loadError = false;

  @ViewChild(MatPaginator) paginator!: MatPaginator;
  @ViewChild(MatSort) sort!: MatSort;

  private filterState: AlertFilter = { search: '', severity: 'All', status: 'All' };
  private readonly destroy$ = new Subject<void>();

  constructor(private readonly alertService: AlertService) {
    this.dataSource.filterPredicate = (alert, rawFilter) =>
      AlertListComponent.matchesFilter(alert, JSON.parse(rawFilter) as AlertFilter);
  }

  ngOnInit(): void {
    this.loadAlerts();
  }

  ngAfterViewInit(): void {
    // Paginator and sort only exist after the view renders, so wire them here.
    this.dataSource.paginator = this.paginator;
    this.dataSource.sort = this.sort;
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }

  /** Number of alerts after filters are applied (shown in the header badge). */
  get filteredCount(): number {
    return this.dataSource.filteredData.length;
  }

  loadAlerts(): void {
    this.isLoading = true;
    this.loadError = false;
    this.alertService
      .getAlerts()
      .pipe(takeUntil(this.destroy$))
      .subscribe({
        next: (alerts) => {
          this.dataSource.data = alerts;
          this.isLoading = false;
        },
        error: () => {
          this.loadError = true;
          this.isLoading = false;
        }
      });
  }

  onSearch(event: Event): void {
    this.updateFilter({ search: (event.target as HTMLInputElement).value.trim() });
  }

  onSeverityChange(event: Event): void {
    this.updateFilter({ severity: (event.target as HTMLSelectElement).value as AlertFilter['severity'] });
  }

  onStatusChange(event: Event): void {
    this.updateFilter({ status: (event.target as HTMLSelectElement).value as AlertFilter['status'] });
  }

  getSeverityClass(severity: AlertSeverity): string {
    return severity.toLowerCase();
  }

  getStatusClass(status: AlertStatus): string {
    return status.toLowerCase().replace(/\s+/g, '-');
  }

  private updateFilter(change: Partial<AlertFilter>): void {
    this.filterState = { ...this.filterState, ...change };
    // MatTableDataSource only re-filters when the filter string changes.
    this.dataSource.filter = JSON.stringify(this.filterState);
    this.paginator?.firstPage();
  }

  static matchesFilter(alert: SecurityAlert, filter: AlertFilter): boolean {
    const search = filter.search.toLowerCase();
    const matchesSearch =
      !search ||
      alert.title.toLowerCase().includes(search) ||
      alert.id.toLowerCase().includes(search) ||
      alert.sourceIp.includes(search) ||
      alert.destinationIp.includes(search);
    const matchesSeverity = filter.severity === 'All' || alert.severity === filter.severity;
    const matchesStatus = filter.status === 'All' || alert.status === filter.status;
    return matchesSearch && matchesSeverity && matchesStatus;
  }
}

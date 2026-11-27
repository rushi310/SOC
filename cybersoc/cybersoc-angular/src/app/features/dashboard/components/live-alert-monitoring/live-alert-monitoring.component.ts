import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnDestroy, OnInit } from '@angular/core';
import { EMPTY, Subject, catchError, switchMap, takeUntil, tap, timer } from 'rxjs';

import { ApiError } from '../../../../core/models/api.model';
import { LiveAlert, SEVERITY_LABELS, Severity } from '../../models/dashboard.models';
import { DashboardService } from '../../services/dashboard.service';

/**
 * Live feed of newly detected alerts.
 *
 * Polls GET /dashboard/live-alerts every 10 s with a `since` cursor (the newest detectedAt seen),
 * so each poll returns only new alerts. Polling instead of Server-Sent Events: EventSource cannot
 * send the Authorization header, and putting tokens in URLs leaks them into logs.
 * In the local profile new alerts come from the SIMULATED telemetry generator.
 */
@Component({
  selector: 'app-live-alert-monitoring',
  templateUrl: './live-alert-monitoring.component.html',
  styleUrls: ['./live-alert-monitoring.component.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class LiveAlertMonitoringComponent implements OnInit, OnDestroy {
  static readonly POLL_INTERVAL_MS = 10_000;
  static readonly MAX_ROWS = 10;

  alerts: LiveAlert[] = [];
  loading = true;
  error: ApiError | null = null;

  private cursor: string | null = null;
  private readonly destroy$ = new Subject<void>();

  constructor(private readonly dashboard: DashboardService, private readonly cdr: ChangeDetectorRef) {}

  ngOnInit(): void {
    this.dashboard.refresh$
      .pipe(
        tap(() => this.reset()),
        // switchMap: a refresh cancels the running poll loop and starts a new one.
        switchMap(() => timer(0, LiveAlertMonitoringComponent.POLL_INTERVAL_MS)),
        switchMap(() =>
          this.dashboard.liveAlerts(this.cursor, LiveAlertMonitoringComponent.MAX_ROWS).pipe(
            // A failed poll shows a warning but keeps the loop alive for the next tick.
            catchError((error: ApiError) => {
              this.error = error;
              this.loading = false;
              this.cdr.markForCheck();
              return EMPTY;
            })
          )
        ),
        takeUntil(this.destroy$)
      )
      .subscribe((incoming) => this.merge(incoming));
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }

  severityClass(severity: Severity): string {
    return `sev-${severity.toLowerCase()}`;
  }

  severityLabel(severity: Severity): string {
    return SEVERITY_LABELS[severity];
  }

  trackByAlertId(_index: number, alert: LiveAlert): string {
    return alert.id;
  }

  /** Newest first, de-duplicated by id, capped at MAX_ROWS; advances the cursor. */
  private merge(incoming: LiveAlert[]): void {
    this.loading = false;
    this.error = null;
    if (incoming.length > 0) {
      const known = new Set(this.alerts.map((a) => a.id));
      const fresh = incoming.filter((a) => !known.has(a.id));
      this.alerts = [...fresh, ...this.alerts].slice(0, LiveAlertMonitoringComponent.MAX_ROWS);
      this.cursor = incoming[0].detectedAt;
    }
    this.cdr.markForCheck();
  }

  private reset(): void {
    this.alerts = [];
    this.cursor = null;
    this.loading = true;
    this.error = null;
  }
}

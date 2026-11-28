import { ChangeDetectionStrategy, Component, Input } from '@angular/core';

import { ReportResult, WidgetView, barWidths } from '../models/report.models';

/** Renders a report result: key figures, a bar series and the table. A widget shows one of them. */
@Component({
  selector: 'app-report-result',
  template: `
    <ng-container *ngIf="result">
      <div class="metric-grid" *ngIf="show('METRICS')">
        <div class="cs-card kpi" *ngFor="let m of result.metrics"><small>{{ m.label }}</small><span class="big">{{ m.value }}</span></div>
      </div>
      <div *ngIf="show('CHART')" class="series">
        <p class="section-title" *ngIf="view === null">{{ result.seriesLabel }}</p>
        <app-state-message *ngIf="!result.series.length" type="empty" message="No data in this period."></app-state-message>
        <div class="hbar" *ngFor="let p of result.series; let i = index">
          <span class="label" [title]="p.label">{{ isEnum(p.label) ? (p.label | enumLabel) : p.label }}</span>
          <span class="track"><span class="fill" [style.width.%]="widths[i]"></span></span>
          <span class="value">{{ p.value }}</span>
        </div>
      </div>
      <div *ngIf="show('TABLE')">
        <app-state-message *ngIf="!result.rows.length" type="empty" message="No rows in this period."></app-state-message>
        <div class="cs-table-scroll" *ngIf="result.rows.length">
          <table class="cs-simple-table">
            <tr><th *ngFor="let c of result.columns">{{ c }}</th></tr>
            <tr *ngFor="let r of result.rows"><td *ngFor="let cell of r">{{ cell }}</td></tr>
          </table>
        </div>
      </div>
    </ng-container>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ReportResultComponent {
  private value: ReportResult | null = null;
  widths: number[] = [];

  /** null: everything (a full report); otherwise one widget view. */
  @Input() view: WidgetView | null = null;

  @Input() set result(result: ReportResult | null) {
    this.value = result;
    this.widths = barWidths(result?.series.map((p) => p.value) ?? []);
  }

  get result(): ReportResult | null {
    return this.value;
  }

  /** Series labels are enum values (CRITICAL, MALWARE) or names (an analyst); only the former are reformatted. */
  isEnum(label: string): boolean {
    return /^[A-Z0-9_]+$/.test(label);
  }

  show(part: WidgetView): boolean {
    return this.view === null || this.view === part;
  }
}

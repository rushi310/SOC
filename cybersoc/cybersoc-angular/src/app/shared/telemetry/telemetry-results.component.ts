import { ChangeDetectionStrategy, Component, EventEmitter, Input, Output } from '@angular/core';

import { EventRow, GroupRow, describeEvent, formatBytes } from './telemetry.models';

const DETAIL_FIELDS: [keyof EventRow, string][] = [
  ['sensor', 'Sensor'], ['action', 'Action'], ['hostName', 'Host'], ['userName', 'User'], ['sourceIp', 'Source IP'],
  ['destinationIp', 'Destination IP'], ['destinationPort', 'Port'], ['protocol', 'Protocol'], ['bytesOut', 'Bytes out'],
  ['processName', 'Process'], ['parentProcess', 'Parent'], ['commandLine', 'Command line'], ['filePath', 'File'],
  ['fileHash', 'Hash'], ['dnsQuery', 'DNS query'], ['authOutcome', 'Sign-in'], ['authMethod', 'Method']
];

/**
 * Results of a telemetry query: events (expandable, with an optional action such as "Raise alert") or the groups
 * of a `| count by` query. Every row is synthetic, so the SIMULATED note is always shown.
 */
@Component({
  selector: 'app-telemetry-results',
  template: `
    <p class="simulated-note"><mat-icon>science</mat-icon>
      Telemetry is SIMULATED: synthetic events from the local generator and seed data; no real sensor is connected.</p>

    <ng-container *ngIf="aggregated; else eventList">
      <app-state-message *ngIf="!groups.length" type="empty" message="No matching events in this time range."></app-state-message>
      <div class="cs-table-scroll" *ngIf="groups.length">
        <table class="cs-simple-table">
          <tr><th *ngFor="let f of groupBy">{{ f }}</th><th class="num">Events</th><th>First seen</th><th>Last seen</th></tr>
          <tr *ngFor="let g of groups">
            <td *ngFor="let f of groupBy" class="mono-cell">{{ g.keys[f] ?? '—' }}</td>
            <td class="num">{{ g.count }}</td>
            <td>{{ g.firstSeen | date: 'dd MMM, HH:mm' }}</td>
            <td>{{ g.lastSeen | date: 'dd MMM, HH:mm' }}</td>
          </tr>
        </table>
      </div>
    </ng-container>

    <ng-template #eventList>
      <app-state-message *ngIf="!events.length" type="empty" message="No matching events in this time range."></app-state-message>
      <ul class="event-list">
        <li *ngFor="let e of events; trackBy: trackById">
          <div class="event-line">
            <button mat-icon-button type="button" (click)="toggle(e)" [attr.aria-expanded]="expanded === e.id"
                    [attr.aria-label]="'Details of the event at ' + (e.occurredAt | date: 'medium')">
              <mat-icon>{{ expanded === e.id ? 'expand_less' : 'expand_more' }}</mat-icon></button>
            <small class="when">{{ e.occurredAt | date: 'dd MMM, HH:mm:ss' }}</small>
            <span class="cs-badge neutral">{{ e.eventType | enumLabel }}</span>
            <strong>{{ e.hostName || '—' }}</strong>
            <span class="what">{{ describe(e) }}</span>
            <button mat-stroked-button type="button" class="event-action" *ngIf="actionLabel" [disabled]="actionDisabled"
                    (click)="action.emit(e)">{{ actionLabel }}</button>
          </div>
          <dl class="cs-facts event-detail" *ngIf="expanded === e.id">
            <ng-container *ngFor="let f of detailFields">
              <div *ngIf="value(e, f[0]) !== null"><dt>{{ f[1] }}</dt><dd class="mono-cell">{{ value(e, f[0]) }}</dd></div>
            </ng-container>
            <div><dt>Event id</dt><dd class="mono-cell">{{ e.id }}</dd></div>
          </dl>
        </li>
      </ul>
    </ng-template>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class TelemetryResultsComponent {
  @Input() aggregated = false;
  @Input() events: EventRow[] = [];
  @Input() groups: GroupRow[] = [];
  @Input() groupBy: string[] = [];
  /** Label of a per-event action button (none when null). */
  @Input() actionLabel: string | null = null;
  @Input() actionDisabled = false;
  @Output() readonly action = new EventEmitter<EventRow>();

  readonly detailFields = DETAIL_FIELDS;
  readonly describe = describeEvent;
  expanded: string | null = null;

  toggle(e: EventRow): void {
    this.expanded = this.expanded === e.id ? null : e.id;
  }

  value(e: EventRow, key: keyof EventRow): string | null {
    const v = e[key];
    if (v === null || v === undefined) {
      return null;
    }
    return key === 'bytesOut' ? `${formatBytes(v as number)} (${v})` : String(v);
  }

  trackById(_: number, e: EventRow): string {
    return e.id;
  }
}

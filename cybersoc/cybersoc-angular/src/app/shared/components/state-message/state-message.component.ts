import { ChangeDetectionStrategy, Component, EventEmitter, Input, Output } from '@angular/core';

/**
 * Consistent loading / empty / error / forbidden placeholder for cards and pages.
 *   <app-state-message type="error" [message]="err.message" (retry)="reload()"></app-state-message>
 */
@Component({
  selector: 'app-state-message',
  template: `
    <div class="state" [class]="'state state--' + type" role="status" [attr.aria-live]="type === 'error' ? 'assertive' : 'polite'">
      <mat-spinner *ngIf="type === 'loading'" diameter="22" strokeWidth="3"></mat-spinner>
      <mat-icon *ngIf="type !== 'loading'">{{ icon }}</mat-icon>
      <span>{{ message || defaultMessage }}</span>
      <button *ngIf="type === 'error' && retryable" type="button" class="state__retry" (click)="retry.emit()">Retry</button>
    </div>
  `,
  styles: [`
    .state { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 8px;
             min-height: 120px; padding: 20px; text-align: center; font-size: 12px; color: var(--cs-text-muted); }
    .state mat-icon { color: var(--cs-text-muted); }
    .state--error mat-icon { color: #fb7185; }
    .state--forbidden mat-icon { color: #fb923c; }
    .state__retry { background: none; border: 1px solid var(--cs-border); border-radius: 5px; padding: 5px 12px;
                    color: var(--cs-accent); font-size: 12px; }
    .state__retry:hover { background: var(--cs-surface-elevated); }
  `],
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class StateMessageComponent {
  @Input() type: 'loading' | 'empty' | 'error' | 'forbidden' = 'loading';
  @Input() message?: string;
  @Input() retryable = true;
  @Output() readonly retry = new EventEmitter<void>();

  get icon(): string {
    return { loading: '', empty: 'inbox', error: 'error_outline', forbidden: 'lock' }[this.type];
  }

  get defaultMessage(): string {
    return {
      loading: 'Loading...',
      empty: 'No data to display.',
      error: 'Something went wrong.',
      forbidden: 'You do not have permission to view this.'
    }[this.type];
  }
}

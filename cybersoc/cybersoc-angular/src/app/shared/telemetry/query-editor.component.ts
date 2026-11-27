import {
  ChangeDetectionStrategy,
  ChangeDetectorRef,
  Component,
  EventEmitter,
  Input,
  OnDestroy,
  OnInit,
  Output
} from '@angular/core';
import { FormControl } from '@angular/forms';
import { Observable, Subject, catchError, debounceTime, distinctUntilChanged, of, startWith, switchMap, takeUntil } from 'rxjs';

import { TelemetryApiService } from './telemetry-api.service';
import { FieldInfo, QueryError, ValidationResult } from './telemetry.models';

/**
 * Editor for the telemetry query language. Validates as you type (debounced, on the server: the same parser that
 * runs the query) and points at the problem with its position. A field reference lists every field, its operators
 * and allowed values. `allowAggregation = false` for detection rules (grouping is set on the rule itself).
 */
@Component({
  selector: 'app-query-editor',
  template: `
    <div class="query-editor">
      <mat-form-field appearance="outline" class="query-field">
        <mat-label>{{ label }}</mat-label>
        <textarea matInput [formControl]="control" rows="3" spellcheck="false" autocapitalize="off" class="query-input"
                  maxlength="4000" [placeholder]="placeholder"></textarea>
        <mat-hint *ngIf="result?.valid">Valid{{ result?.aggregated ? ' · grouped by ' + result?.groupBy?.join(', ') : '' }}{{
          result?.fields?.length ? ' · fields: ' + result?.fields?.join(', ') : '' }}</mat-hint>
        <mat-hint *ngIf="checking && !result">Checking…</mat-hint>
      </mat-form-field>
      <div class="query-problem" role="alert" *ngIf="error as e">
        <code>{{ snippet(e).before }}<mark>{{ snippet(e).marked }}</mark>{{ snippet(e).after }}</code>
        <span>{{ e.message }} (position {{ e.position + 1 }})</span>
      </div>
      <button mat-button type="button" class="field-toggle" (click)="showFields = !showFields"
              [attr.aria-expanded]="showFields">
        <mat-icon>{{ showFields ? 'expand_less' : 'help_outline' }}</mat-icon> Field reference
      </button>
      <div class="field-ref" *ngIf="showFields">
        <p>Combine conditions with <code>and</code>, <code>or</code>, <code>not</code> and parentheses. Text compares
          case-insensitively; quote values with spaces. <code>*</code> matches every event.
          <ng-container *ngIf="allowAggregation">Add <code>| count by host.name</code> to group.</ng-container>
          Example: <code>event.type = process and process.command_line contains "-enc"</code></p>
        <div class="cs-table-scroll" *ngIf="fields$ | async as fields">
          <table class="cs-simple-table">
            <tr><th>Field</th><th>Operators</th><th>Values</th></tr>
            <tr *ngFor="let f of fields; trackBy: trackByName">
              <td><code>{{ f.name }}</code><small>{{ f.description }}</small></td>
              <td>{{ f.operators.join(' ') }}</td>
              <td>{{ f.values.length ? f.values.join(', ') : (f.type | lowercase) }}</td>
            </tr>
          </table>
        </div>
      </div>
    </div>
  `,
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class QueryEditorComponent implements OnInit, OnDestroy {
  @Input() control!: FormControl<string>;
  @Input() allowAggregation = true;
  @Input() label = 'Query';
  @Input() placeholder = 'event.type = process and process.name = powershell.exe';
  /** The latest validation (null while empty or when the server cannot be reached). */
  @Output() readonly validated = new EventEmitter<ValidationResult | null>();

  result: ValidationResult | null = null;
  checking = false;
  showFields = false;
  readonly fields$: Observable<FieldInfo[]> = this.api.fields().pipe(catchError(() => of([])));
  private readonly destroy$ = new Subject<void>();

  constructor(private readonly api: TelemetryApiService, private readonly cdr: ChangeDetectorRef) {}

  get error(): QueryError | null {
    return this.result && !this.result.valid ? this.result.errors[0] ?? null : null;
  }

  ngOnInit(): void {
    this.control.valueChanges.pipe(
      startWith(this.control.value),
      debounceTime(350),
      distinctUntilChanged(),
      switchMap((query) => {
        this.checking = !!query.trim();
        this.result = null;
        this.cdr.markForCheck();
        return query.trim() ? this.api.validate(query, this.allowAggregation).pipe(catchError(() => of(null))) : of(null);
      }),
      takeUntil(this.destroy$)
    ).subscribe((result) => {
      this.checking = false;
      this.result = result;
      if (result && !result.valid) {
        this.control.setErrors({ ...(this.control.errors ?? {}), query: result.errors[0]?.message ?? 'Invalid query' });
        this.control.markAsTouched();
      }
      this.validated.emit(result);
      this.cdr.markForCheck();
    });
  }

  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }

  /** The query around the problem, with the problem marked. */
  snippet(e: QueryError): { before: string; marked: string; after: string } {
    const text = this.control.value;
    const start = Math.max(0, e.position - 30);
    const end = Math.min(text.length, e.position + e.length);
    return {
      before: (start > 0 ? '…' : '') + text.slice(start, e.position),
      marked: text.slice(e.position, end) || ' ',
      after: text.slice(end, end + 30) + (end + 30 < text.length ? '…' : '')
    };
  }

  trackByName(_: number, f: FieldInfo): string {
    return f.name;
  }
}

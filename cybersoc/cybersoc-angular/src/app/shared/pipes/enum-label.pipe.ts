import { Pipe, PipeTransform } from '@angular/core';

/** Acronyms kept upper-case when an API enum is turned into a label. */
const ACRONYMS = new Set(['IP', 'URL', 'DNS', 'EDR', 'SLA', 'SIEM']);

/**
 * Turns API enum values into readable labels: `IN_PROGRESS` → "In progress", `BLOCK_IP` → "Block IP".
 *   {{ alert.status | enumLabel }}
 */
@Pipe({ name: 'enumLabel' })
export class EnumLabelPipe implements PipeTransform {
  transform(value: string | null | undefined): string {
    if (!value) {
      return '—';
    }
    return value
      .split('_')
      .map((word, i) => {
        if (ACRONYMS.has(word)) {
          return word;
        }
        const lower = word.toLowerCase();
        return i === 0 ? lower.charAt(0).toUpperCase() + lower.slice(1) : lower;
      })
      .join(' ');
  }
}

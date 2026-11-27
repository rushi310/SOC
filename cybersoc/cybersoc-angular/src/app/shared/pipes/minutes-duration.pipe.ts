import { Pipe, PipeTransform } from '@angular/core';

/**
 * Minutes → compact human duration: 6.4 → "6m", 812 → "13h 32m", 3000 → "2d 2h".
 * null/undefined → "—" (no data yet).
 */
@Pipe({ name: 'minutesDuration' })
export class MinutesDurationPipe implements PipeTransform {
  transform(minutes: number | null | undefined): string {
    if (minutes === null || minutes === undefined || Number.isNaN(minutes)) {
      return '—';
    }
    const total = Math.round(minutes);
    if (total < 60) {
      return `${total}m`;
    }
    const days = Math.floor(total / 1440);
    const hours = Math.floor((total % 1440) / 60);
    const mins = total % 60;
    return days > 0 ? `${days}d ${hours}h` : `${hours}h ${mins}m`;
  }
}

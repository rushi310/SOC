import { ChangeDetectorRef, Component } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { Subject, of, throwError } from 'rxjs';

import { AuthService } from '../core/auth/auth.service';
import { ApiError } from '../core/models/api.model';
import { FakeAuthService, makeUser } from '../testing/auth-testing';
import { HasPermissionDirective } from './directives/has-permission.directive';
import { EnumLabelPipe } from './pipes/enum-label.pipe';
import { MinutesDurationPipe } from './pipes/minutes-duration.pipe';
import { ActionRunner } from './utils/action-runner';
import { LoadState, reloadState, toLoadState } from './utils/load-state';

@Component({
  template: `
    <button id="assign" *appHasPermission="'alerts.assign'">Assign</button>
    <a id="any" *appHasPermission="['audit.read', 'alerts.read']">Either</a>
    <span id="open" *appHasPermission="[]">Everyone</span>
  `
})
class HostComponent {}

describe('HasPermissionDirective', () => {
  let fixture: ComponentFixture<HostComponent>;
  let auth: FakeAuthService;
  const el = (id: string) => fixture.nativeElement.querySelector(`#${id}`);

  beforeEach(() => {
    auth = new FakeAuthService();
    TestBed.configureTestingModule({
      declarations: [HasPermissionDirective, HostComponent],
      providers: [{ provide: AuthService, useValue: auth }]
    });
    fixture = TestBed.createComponent(HostComponent);
  });

  it('renders only what the user is permitted to see', () => {
    auth.signIn(makeUser(['alerts.read']));
    fixture.detectChanges();

    expect(el('assign')).toBeNull();
    expect(el('any')).not.toBeNull();
    expect(el('open')).not.toBeNull();
  });

  it('re-renders when the signed-in user changes', () => {
    auth.signIn(makeUser(['alerts.assign']));
    fixture.detectChanges();
    expect(el('assign')).not.toBeNull();

    auth.signOut();
    fixture.detectChanges();
    expect(el('assign')).toBeNull();
  });
});

describe('MinutesDurationPipe', () => {
  const pipe = new MinutesDurationPipe();

  it('formats minutes, hours and days compactly', () => {
    expect(pipe.transform(6.4)).toBe('6m');
    expect(pipe.transform(812)).toBe('13h 32m');
    expect(pipe.transform(3000)).toBe('2d 2h');
  });

  it('shows a dash when there is no data', () => {
    expect(pipe.transform(null)).toBe('—');
    expect(pipe.transform(undefined)).toBe('—');
  });
});

describe('toLoadState', () => {
  it('emits loading then ready', () => {
    const states: LoadState<number>[] = [];
    toLoadState(of(42)).subscribe((s) => states.push(s));

    expect(states).toEqual([{ status: 'loading' }, { status: 'ready', data: 42 }]);
  });

  it('turns an error into an error state instead of erroring the stream', () => {
    const error: ApiError = { status: 500, code: 'INTERNAL_ERROR', message: 'boom', fieldErrors: [] };
    const states: LoadState<number>[] = [];
    let errored = false;
    toLoadState<number>(throwError(() => error)).subscribe({ next: (s) => states.push(s), error: () => (errored = true) });

    expect(states[1]).toEqual({ status: 'error', error });
    expect(errored).toBeFalse();
  });
});

describe('EnumLabelPipe', () => {
  const pipe = new EnumLabelPipe();

  it('turns API enum values into readable labels and keeps acronyms', () => {
    expect(pipe.transform('IN_PROGRESS')).toBe('In progress');
    expect(pipe.transform('BLOCK_IP')).toBe('Block IP');
    expect(pipe.transform(null)).toBe('—');
  });
});

describe('reloadState', () => {
  it('shows loading on the first load but not on a reload', () => {
    const first: LoadState<number>[] = [];
    const again: LoadState<number>[] = [];
    reloadState(of(1), false).subscribe((s) => first.push(s));
    reloadState(of(2), true).subscribe((s) => again.push(s));

    expect(first.map((s) => s.status)).toEqual(['loading', 'ready']);
    expect(again).toEqual([{ status: 'ready', data: 2 }]);
  });
});

describe('ActionRunner', () => {
  const cdr = { markForCheck: jasmine.createSpy('markForCheck') } as unknown as ChangeDetectorRef;

  it('is busy while a request runs and records the API error', () => {
    const runner = new ActionRunner(cdr);
    const pending = new Subject<number>();
    const seen: number[] = [];

    runner.run(pending, (v) => seen.push(v));
    expect(runner.busy).toBeTrue();
    pending.next(5);
    pending.complete();
    expect(runner.busy).toBeFalse();
    expect(seen).toEqual([5]);

    const error: ApiError = { status: 409, code: 'INVALID_TRANSITION', message: 'nope', fieldErrors: [] };
    runner.run(throwError(() => error), () => fail('should not succeed'));
    expect(runner.error).toEqual(error);
    runner.destroy();
  });

  it('cancels a pending request when destroyed', () => {
    const runner = new ActionRunner(cdr);
    const pending = new Subject<number>();
    runner.run(pending, () => fail('component is gone'));

    runner.destroy();
    pending.next(1);

    expect(pending.observed).toBeFalse();
  });
});

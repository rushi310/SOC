import { FormControl, Validators } from '@angular/forms';

import { TouchedErrorStateMatcher } from './touched-error-state-matcher';

describe('TouchedErrorStateMatcher', () => {
  const matcher = new TouchedErrorStateMatcher();

  it('shows an error only for an invalid field that was touched', () => {
    const control = new FormControl('', Validators.required);
    expect(matcher.isErrorState(control)).toBeFalse();

    control.markAsTouched();
    expect(matcher.isErrorState(control)).toBeTrue();

    control.setValue('x');
    expect(matcher.isErrorState(control)).toBeFalse();
  });

  it('a reset after a successful submit clears the error state', () => {
    const control = new FormControl('value', Validators.required);
    control.markAsTouched();

    control.reset('');

    expect(matcher.isErrorState(control)).toBeFalse();
    expect(matcher.isErrorState(null)).toBeFalse();
  });
});

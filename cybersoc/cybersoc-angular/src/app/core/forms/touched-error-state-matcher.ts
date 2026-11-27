import { Injectable, Provider } from '@angular/core';
import { AbstractControl } from '@angular/forms';
import { ErrorStateMatcher } from '@angular/material/core';

/**
 * Shows a field error only once the field was touched. Material's default also shows errors as soon as the form was
 * submitted, so an inline "add" form that resets after a successful submit would show its empty required fields in
 * red. Every submit handler calls `markAllAsTouched()` on an invalid form, so real errors still appear on submit.
 */
@Injectable()
export class TouchedErrorStateMatcher implements ErrorStateMatcher {
  isErrorState(control: AbstractControl | null): boolean {
    return !!control && control.invalid && control.touched;
  }
}

/**
 * Add to a feature module's own `providers`: MatInputModule provides its own default ErrorStateMatcher in every
 * module that imports it, so a root-level override would never reach lazy-loaded feature modules.
 */
export const TOUCHED_ERROR_STATE: Provider = { provide: ErrorStateMatcher, useClass: TouchedErrorStateMatcher };

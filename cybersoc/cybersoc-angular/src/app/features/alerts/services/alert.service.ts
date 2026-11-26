
import { Injectable } from '@angular/core';
import { Observable, of } from 'rxjs';

import { SecurityAlert } from '../models/alert.model';
import { MOCK_ALERTS } from './alert-data.model';

@Injectable({
  providedIn: 'root'
})
export class AlertService {

  getAlerts(): Observable<SecurityAlert[]> {
    return of(MOCK_ALERTS);
  }

}

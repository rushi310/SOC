import { Component, OnDestroy, OnInit } from '@angular/core';
import { AlertStreamService, LiveAlert } from '../../services/alert-stream.service';
import { Subject, takeUntil } from 'rxjs';

@Component({
  selector: 'app-live-alert-monitoring',
  templateUrl: './live-alert-monitoring.component.html',
  styleUrls: ['./live-alert-monitoring.component.scss']
})
export class LiveAlertMonitoringComponent implements OnInit, OnDestroy {
  alerts: LiveAlert[] = [];
  private destroy$ = new Subject<void>();
  isLive = true;
  constructor(private alertStreamService: AlertStreamService) { }

  ngOnInit(): void {
    this.alertStreamService.getLiveAlerts()
    .pipe(
      takeUntil(this.destroy$)
    ).subscribe((alert:LiveAlert)=>{
      this.alerts.unshift(alert);
      this.alerts = this.alerts.slice(0,10);
    });
  }
  ngOnDestroy():void{
    this.destroy$.next();
    this.destroy$.complete();
  }
  trackByAlertId(index: number, alert:LiveAlert):number{
    return alert.id;
  }
}

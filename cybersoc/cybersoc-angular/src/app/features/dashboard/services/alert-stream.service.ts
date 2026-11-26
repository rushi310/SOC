import { Injectable } from '@angular/core';
import { Observable, interval, map } from 'rxjs';


  export interface LiveAlert{
  id: number;
  title: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  sourceIp: string;
  destinationIp: string;
  timestamp: Date;
  }

@Injectable({
  providedIn: 'root'
})
export class AlertStreamService {
  private alertMessages = [
    {
      title: 'Multiple failed login attempts detected',
      severity: 'Critical' as const
    },
    {
      title: 'Suspicious PowerShell execution',
      severity: 'High' as const
    },
    {
      title: 'Unusual outbound network traffic',
      severity: 'Medium' as const
    },
    {
      title: 'Endpoint security scan completed',
      severity: 'Low' as const
    },
    {
      title: 'Potential brute force activity detected',
      severity: 'High' as const
    },
  ]
  getLiveAlerts(): Observable<LiveAlert>{
    return interval(4000).pipe(
      map(()=>{
        const randomIndex = Math.floor(
          Math.random() * this.alertMessages.length
        );
        const selectedAlert = this.alertMessages[randomIndex];

        return{
          id: Date.now(),
          title: selectedAlert.title,
          severity: selectedAlert.severity,
          sourceIp: '192.168.1.' + Math.floor(Math.random()*255),
          destinationIp: '10.0.0.' + Math.floor(Math.random()*255),
          timestamp: new Date()
        };
      })
    );
  }
}

import { Component, OnInit } from '@angular/core';

interface SecurityMetric {
  title: string;
  value: string;
  change: string;
  icon: string;
  description: string;
  color: string;
  trend: 'up' | 'down';
}

@Component({
  selector: 'app-security-overview',
  templateUrl: './security-overview.component.html',
  styleUrls: ['./security-overview.component.scss']
})
export class SecurityOverviewComponent implements OnInit {

  constructor() { }

  ngOnInit(): void {
  }


  metrics: SecurityMetric[] = [
    {
      title: 'Total Alerts',
      value: '2,458',
      change: '+12.5%',
      icon: 'notifications_active',
      description: 'Compared to last 24 hours',
      color: 'cyan',
      trend: 'up'
    },
    {
      title: 'Critical Alerts',
      value: '18',
      change: '-8.2%',
      icon: 'warning',
      description: 'Compared to last 24 hours',
      color: 'red',
      trend: 'down'
    },
    {
      title: 'Open Incidents',
      value: '42',
      change: '+4.3%',
      icon: 'crisis_alert',
      description: 'Currently under investigation',
      color: 'orange',
      trend: 'up'
    },
    {
      title: 'Monitored Assets',
      value: '1,284',
      change: '+2.1%',
      icon: 'devices',
      description: 'Connected and monitored',
      color: 'green',
      trend: 'up'
    }
  ];
}

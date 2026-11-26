import { Component, OnInit } from '@angular/core';
import { ChartConfiguration, ChartOptions } from 'chart.js';

@Component({
  selector: 'app-alert-trend',
  templateUrl: './alert-trend.component.html',
  styleUrls: ['./alert-trend.component.scss']
})
export class AlertTrendComponent implements OnInit {
  public lineChartData: ChartConfiguration<'line'>['data']={
    labels:[
      'Mon', 'Tue', 'Wed', 'Thu', 'Fri','Sat', 'Sun'
    ],
    datasets: [
      {
        data: [320, 450, 380, 620, 510, 720, 580],
        label: 'Total Alerts',
        borderColor: '#36c5f0',
        backgroundColor: 'rgba(54, 197, 240, 0.12)',
        fill: true,
        tension: 0.4,
        pointRadius: 3,
        pointBackgroundColor: '#36c5f0'
      },
      {
        data: [25, 38, 30, 55, 42, 68, 48],
        label: 'Critical Alerts',
        borderColor: '#fb7185',
        backgroundColor: 'rgba(251, 113, 133, 0.08)',
        fill: false,
        tension: 0.4,
        pointRadius: 3
      }
    ]
  };
  public lineChartOptions: ChartOptions<'line'>={
    responsive: true,
    maintainAspectRatio: false,
    plugins:{
      legend:{
        labels:{
          color:'#a7b4c8'
        }
      }
    },
    scales:{
      x:{
        ticks:{color:'#8493a9'},
        grid:{color:'#25344a'}
      },
      y:{
        beginAtZero:true,
        ticks:{color:'#8493a9'},
        grid:{color:'#25344a'}
      }
    }
  }

  ngOnInit(): void {
  }

}

import { Component} from '@angular/core';
import { ChartConfiguration, ChartOptions } from 'chart.js';

@Component({
  selector: 'app-severity-distribution',
  templateUrl: './severity-distribution.component.html',
  styleUrls: ['./severity-distribution.component.scss']
})
export class SeverityDistributionComponent {
  public doughnutChartData: ChartConfiguration<'doughnut'>['data']={
    labels:['Critical','High', 'Medium', 'Low'],
    datasets:[
      {
        data:[18, 65, 120, 85],
        backgroundColor:[
          '#ef4444',
          '#f97316',
          '#3b82f6',
          '#22c55e'
        ],
        borderWidth: 0,
        hoverOffset: 8
      }
    ]
  };
  public doughnutChartOptions: ChartOptions<'doughnut'> ={
    responsive: true,
    maintainAspectRatio:false,
    cutout: '70',
    plugins: {
      legend:{
        position:'bottom',
        labels:{
          color:'#a7b3c8',
          padding:18,
          usePointStyle:true
        }
      }
    }
  }
}

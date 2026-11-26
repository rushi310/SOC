import { Component, OnInit } from '@angular/core';
import { AlertService } from "../../services/alert.service";
import { Subject, takeUntil } from "rxjs";
import { SecurityAlert, AlertSeverity,AlertStatus } from "../../models/alert.model";

@Component({
  selector: 'app-alert-list',
  templateUrl: './alert-list.component.html',
  styleUrls: ['./alert-list.component.scss']
})
export class AlertListComponent implements OnInit {

alerts:SecurityAlert[] = [];
  searchText = '';
  selectedSeverity = 'All';
  selectedStatus = 'All';
  private destroy$ = new Subject<void>();
  constructor(private alertService:AlertService) { }

  ngOnInit(): void {
    this.loadAlerts();
  }
  loadAlerts():void{
    this.alertService.getAlerts()
    .pipe(takeUntil(this.destroy$))
    .subscribe({
      next:(data) =>{
        this.alerts = data;
      },
      error:(error)=>{
        console.error("Error loading alerts:", error);
      }
    });
  }
  get filteredAlerts():SecurityAlert[]{
    return this.alerts.filter(alert =>{
      const matchesSearch = 
      alert.title.toLowerCase().includes(this.searchText.toLowerCase()) ||
      alert.id.toLowerCase().includes(this.searchText.toLowerCase()) ||
      alert.sourceIp.includes(this.searchText)||
      alert.destinationIp.includes(this.searchText);

      const matchesSeverity = 
        this.selectedSeverity === 'All' ||
        alert.severity === this.selectedSeverity;

      const matchesStatus = 
        this.selectedStatus === 'All' ||
        alert.status === this.selectedStatus;

        return matchesSearch && matchesSeverity && matchesStatus;
    });
  }
  onSearch(event:Event):void{
    const input = event.target as HTMLInputElement;
    this.searchText = input.value.trim();
  }
  onSeverityChange(event: Event): void{
    const select = event.target as HTMLSelectElement;
    this.selectedSeverity = select.value;
  }
  onStatusChange(event:Event):void{
    const select = event.target as HTMLSelectElement;
    this.selectedStatus = select.value;
  }
  getSeverityClass(severity:AlertSeverity):string{
    return severity.toLowerCase();
  }
  getStatusClass(status:AlertStatus):string{
    return status.toLowerCase().replace(/\s+/g,'-')
  }
  ngOnDestroy(): void {
    this.destroy$.next();
    this.destroy$.complete();
  }
}

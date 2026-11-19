import { Component } from '@angular/core';
import { Router } from "@angular/router";

interface NavigationItem {
  label: string;
  icon: string;
  route: string
}

@Component({
  selector: 'app-sidebar',
  templateUrl: './sidebar.component.html',
  styleUrls: ['./sidebar.component.scss']
})
export class SidebarComponent {
  navigationItems: NavigationItem[] = [
    { label: 'Command Center', icon: 'dashboard', route: '/dashboard' },
    { label: 'Alert Operations', icon: 'notifications_active', route: '/alerts' },
    { label: 'Incident Response', icon: 'crisis_alert', route: '/incidents' },
    { label: 'Investigations', icon: 'search', route: '/investigations' },
    { label: 'Threat Intelligence', icon: 'travel_explore', route: '/threat-intelligence' }
  ];
  constructor(public router: Router) { }

  isActive(route: string):boolean{
    return this.router.url === route || 
      this.router.url.startsWith(route + '/');
  }

}

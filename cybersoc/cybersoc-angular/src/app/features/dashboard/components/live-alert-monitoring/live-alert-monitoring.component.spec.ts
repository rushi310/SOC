import { ComponentFixture, TestBed } from '@angular/core/testing';

import { LiveAlertMonitoringComponent } from './live-alert-monitoring.component';

describe('LiveAlertMonitoringComponent', () => {
  let component: LiveAlertMonitoringComponent;
  let fixture: ComponentFixture<LiveAlertMonitoringComponent>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      declarations: [ LiveAlertMonitoringComponent ]
    })
    .compileComponents();

    fixture = TestBed.createComponent(LiveAlertMonitoringComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });
});

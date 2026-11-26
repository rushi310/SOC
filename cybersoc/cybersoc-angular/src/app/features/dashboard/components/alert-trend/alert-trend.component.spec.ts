import { ComponentFixture, TestBed } from '@angular/core/testing';

import { AlertTrendComponent } from './alert-trend.component';

describe('AlertTrendComponent', () => {
  let component: AlertTrendComponent;
  let fixture: ComponentFixture<AlertTrendComponent>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      declarations: [ AlertTrendComponent ]
    })
    .compileComponents();

    fixture = TestBed.createComponent(AlertTrendComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });
});

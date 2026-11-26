import { ComponentFixture, TestBed } from '@angular/core/testing';

import { AnalystWorkloadComponent } from './analyst-workload.component';

describe('AnalystWorkloadComponent', () => {
  let component: AnalystWorkloadComponent;
  let fixture: ComponentFixture<AnalystWorkloadComponent>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      declarations: [ AnalystWorkloadComponent ]
    })
    .compileComponents();

    fixture = TestBed.createComponent(AnalystWorkloadComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });
});

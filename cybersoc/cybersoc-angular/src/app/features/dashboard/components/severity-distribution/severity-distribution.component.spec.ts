import { ComponentFixture, TestBed } from '@angular/core/testing';

import { SeverityDistributionComponent } from './severity-distribution.component';

describe('SeverityDistributionComponent', () => {
  let component: SeverityDistributionComponent;
  let fixture: ComponentFixture<SeverityDistributionComponent>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      declarations: [ SeverityDistributionComponent ]
    })
    .compileComponents();

    fixture = TestBed.createComponent(SeverityDistributionComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });
});

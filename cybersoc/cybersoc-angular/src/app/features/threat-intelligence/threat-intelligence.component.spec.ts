import { ComponentFixture, TestBed } from '@angular/core/testing';

import { ThreatIntelligenceComponent } from './threat-intelligence.component';

describe('ThreatIntelligenceComponent', () => {
  let component: ThreatIntelligenceComponent;
  let fixture: ComponentFixture<ThreatIntelligenceComponent>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      declarations: [ ThreatIntelligenceComponent ]
    })
    .compileComponents();

    fixture = TestBed.createComponent(ThreatIntelligenceComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });
});

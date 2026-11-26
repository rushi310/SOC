import { ComponentFixture, TestBed } from '@angular/core/testing';

import { IntegrationHealthComponent } from './integration-health.component';

describe('IntegrationHealthComponent', () => {
  let component: IntegrationHealthComponent;
  let fixture: ComponentFixture<IntegrationHealthComponent>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      declarations: [ IntegrationHealthComponent ]
    })
    .compileComponents();

    fixture = TestBed.createComponent(IntegrationHealthComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('should create', () => {
    expect(component).toBeTruthy();
  });
});

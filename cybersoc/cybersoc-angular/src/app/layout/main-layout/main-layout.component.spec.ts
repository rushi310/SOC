import { NO_ERRORS_SCHEMA } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { By } from '@angular/platform-browser';

import { MainLayoutComponent } from './main-layout.component';

describe('MainLayoutComponent', () => {
  let fixture: ComponentFixture<MainLayoutComponent>;
  let component: MainLayoutComponent;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      declarations: [MainLayoutComponent],
      // Sidebar/topbar have their own specs; here only the drawer behaviour matters.
      schemas: [NO_ERRORS_SCHEMA]
    }).compileComponents();
    fixture = TestBed.createComponent(MainLayoutComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('opens the mobile drawer from the topbar menu and closes it from the backdrop', () => {
    fixture.debugElement.query(By.css('app-topbar')).triggerEventHandler('menuToggle', undefined);
    fixture.detectChanges();
    const backdrop = fixture.nativeElement.querySelector('.drawer-backdrop') as HTMLElement;
    expect(component.sidebarOpen).toBeTrue();
    expect(backdrop).not.toBeNull();

    backdrop.click();
    fixture.detectChanges();

    expect(component.sidebarOpen).toBeFalse();
    expect(fixture.nativeElement.querySelector('.drawer-backdrop')).toBeNull();
  });

  it('closes the drawer on Escape', () => {
    component.toggleSidebar();

    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));

    expect(component.sidebarOpen).toBeFalse();
  });
});

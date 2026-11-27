import { ChangeDetectionStrategy, ChangeDetectorRef, Component, EventEmitter, Input, OnDestroy, Output } from '@angular/core';
import { FormBuilder, Validators } from '@angular/forms';
import { Observable, ReplaySubject, combineLatest, map, switchMap } from 'rxjs';

import { ActionRunner } from '../../../../shared/utils/action-runner';
import { LoadState, reloadState } from '../../../../shared/utils/load-state';
import {
  InvestigationDetail,
  INDICATOR_CAPABLE,
  OBSERVABLE_HINTS,
  OBSERVABLE_TYPES,
  ObservableItem,
  ObservableType,
  RELATIONS,
  Relation,
  Relationship
} from '../../models/investigation.models';
import { InvestigationsApiService } from '../../services/investigations-api.service';

/** Node of the relationship map, placed on a circle (no layout library needed at investigation scale). */
export interface MapNode { id: string; label: string; type: ObservableType; x: number; y: number }
export interface MapEdge { id: string; x1: number; y1: number; x2: number; y2: number; label: string }
export interface Workspace { observables: ObservableItem[]; relationships: Relationship[]; nodes: MapNode[]; edges: MapEdge[] }

const MAP_SIZE = 360;

export function layout(observables: ObservableItem[], relationships: Relationship[]): { nodes: MapNode[]; edges: MapEdge[] } {
  const radius = observables.length > 1 ? MAP_SIZE / 2 - 50 : 0;
  const nodes = observables.map((o, i): MapNode => {
    const angle = (2 * Math.PI * i) / Math.max(observables.length, 1) - Math.PI / 2;
    return {
      id: o.id,
      type: o.type,
      label: o.value.length > 22 ? o.value.slice(0, 21) + '…' : o.value,
      x: Math.round(MAP_SIZE / 2 + radius * Math.cos(angle)),
      y: Math.round(MAP_SIZE / 2 + radius * Math.sin(angle))
    };
  });
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const edges = relationships.flatMap((r): MapEdge[] => {
    const a = byId.get(r.sourceId);
    const b = byId.get(r.targetId);
    return a && b ? [{ id: r.id, x1: a.x, y1: a.y, x2: b.x, y2: b.y, label: `${r.sourceValue} ${r.relation} ${r.targetValue}` }] : [];
  });
  return { nodes, edges };
}

/**
 * Observables (normalised by the API: refanged, lower-cased, canonical IPs/URLs) and the relationships between them,
 * as a list and as a small map. Removing an observable also removes its relationships.
 */
@Component({
  selector: 'app-investigation-observables',
  templateUrl: './investigation-observables.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class InvestigationObservablesComponent implements OnDestroy {
  @Output() readonly changed = new EventEmitter<void>();

  readonly types = OBSERVABLE_TYPES;
  readonly relations = RELATIONS;
  readonly hints = OBSERVABLE_HINTS;
  readonly mapSize = MAP_SIZE;
  editable = false;
  promotable = false;

  readonly observableForm = this.fb.nonNullable.group({
    type: ['IP_ADDRESS' as ObservableType, Validators.required],
    value: ['', [Validators.required, Validators.maxLength(2048)]],
    note: ['', Validators.maxLength(1000)]
  });
  readonly relationshipForm = this.fb.nonNullable.group({
    sourceId: ['', Validators.required],
    relation: ['COMMUNICATED_WITH' as Relation, Validators.required],
    targetId: ['', Validators.required],
    note: ['', Validators.maxLength(500)]
  });
  readonly runner = new ActionRunner(this.cdr);

  private current: InvestigationDetail | null = null;
  private readonly investigation$ = new ReplaySubject<InvestigationDetail>(1);
  readonly state$: Observable<LoadState<Workspace>> = this.investigation$.pipe(
    switchMap((inv, n) => reloadState(
      combineLatest({ observables: this.api.observables(inv.id), relationships: this.api.relationships(inv.id) }).pipe(
        map(({ observables, relationships }) => ({ observables, relationships, ...layout(observables, relationships) }))
      ), n > 0))
  );

  @Input() set investigation(value: InvestigationDetail) {
    this.current = value;
    this.editable = value.capabilities.manage && value.status !== 'CONCLUDED';
    this.promotable = this.editable && value.capabilities.promote;
    this.investigation$.next(value);
  }

  constructor(private readonly api: InvestigationsApiService, private readonly fb: FormBuilder,
              private readonly cdr: ChangeDetectorRef) {}

  ngOnDestroy(): void {
    this.runner.destroy();
  }

  addObservable(): void {
    if (!this.current || this.observableForm.invalid) {
      this.observableForm.markAllAsTouched();
      return;
    }
    const v = this.observableForm.getRawValue();
    this.runner.run(this.api.addObservable(this.current.id, { type: v.type, value: v.value.trim(), note: v.note.trim() || null }),
      () => {
        this.observableForm.reset({ type: v.type, value: '', note: '' });
        this.changed.emit();
      });
  }

  /** Network and file observables that are not yet a known indicator can be promoted (needs intel.manage). */
  canPromote(observable: ObservableItem): boolean {
    return this.promotable && !observable.indicatorId && INDICATOR_CAPABLE.includes(observable.type);
  }

  promote(observable: ObservableItem): void {
    if (this.current) {
      this.runner.run(this.api.promote(this.current.id, observable.id), () => this.changed.emit());
    }
  }

  removeObservable(observable: ObservableItem): void {
    if (this.current) {
      this.runner.run(this.api.removeObservable(this.current.id, observable.id), () => this.changed.emit());
    }
  }

  addRelationship(): void {
    const v = this.relationshipForm.getRawValue();
    if (!this.current || this.relationshipForm.invalid) {
      this.relationshipForm.markAllAsTouched();
      return;
    }
    if (v.sourceId === v.targetId) {
      this.runner.fail('Choose two different observables.');
      return;
    }
    this.runner.run(this.api.addRelationship(this.current.id,
      { sourceId: v.sourceId, targetId: v.targetId, relation: v.relation, note: v.note.trim() || null }), () => {
      this.relationshipForm.reset({ sourceId: '', relation: v.relation, targetId: '', note: '' });
      this.changed.emit();
    });
  }

  removeRelationship(relationship: Relationship): void {
    if (this.current) {
      this.runner.run(this.api.removeRelationship(this.current.id, relationship.id), () => this.changed.emit());
    }
  }

  trackById(_: number, item: { id: string }): string {
    return item.id;
  }
}

import { ChangeDetectionStrategy, Component, DestroyRef, OnInit, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { debounceTime, filter } from 'rxjs';
import { Api, Live } from '../core/api';
import { STATUS_LABEL, TACTIC_LABEL, ago } from '../core/format';
import { Incident, IncidentStatus } from '../core/models';
import { SevBadge } from '../shared/sev-badge';

const COLUMNS: IncidentStatus[] = ['new', 'triage', 'investigating', 'contained'];

@Component({
  selector: 'app-incidents',
  imports: [RouterLink, SevBadge],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="page-head">
      <div><h1>Incidentes</h1><p>Alertas agrupados por entidade. Cada coluna é uma etapa da resposta.</p></div>
      <label class="muted"><input type="checkbox" [checked]="showClosed()" (change)="showClosed.set(!showClosed())" /> mostrar fechados</label>
    </div>

    <div class="board">
      @for (col of columns(); track col) {
        <section>
          <h2>{{ statusLabel[col] }} <span>{{ byStatus()[col]?.length ?? 0 }}</span></h2>
          @for (i of byStatus()[col] ?? []; track i.id) {
            <a class="card" [class]="'card sev-' + i.severity" [routerLink]="['/incidentes', i.id]">
              <div class="top"><span class="mono muted">#{{ i.id }}</span><app-sev [severity]="i.severity" /></div>
              <strong>{{ i.title }}</strong>
              <div class="ent">
                @for (ip of i.entities.ip ?? []; track ip) { <span class="tag">{{ ip }}</span> }
                @for (u of i.entities.user ?? []; track u) { <span class="tag">{{ u }}</span> }
              </div>
              @if (i.tactics.length) {
                <div class="chain">
                  @for (t of i.tactics; track t) { <span>{{ tacticLabel[t] ?? t }}</span> }
                </div>
              }
              <div class="meta muted">{{ i.alert_count }} alerta(s) · {{ ago(i.updated_at) }}{{ i.assignee ? ' · ' + i.assignee : '' }}</div>
            </a>
          } @empty { <p class="none">—</p> }
        </section>
      }
    </div>
  `,
  styles: `
    .board { display: grid; grid-auto-flow: column; grid-auto-columns: minmax(250px, 1fr); gap: 12px; overflow-x: auto; }
    section { background: var(--panel); border: 1px solid var(--line); padding: 12px; min-height: 300px; }
    h2 span { color: var(--text); margin-left: 6px; }
    .card { display: grid; gap: 8px; padding: 12px; margin-bottom: 8px; background: var(--panel-2); border: 1px solid var(--line);
      border-left: 3px solid var(--sev); color: var(--text); text-decoration: none; }
    .card:hover { border-color: var(--muted); border-left-color: var(--sev); }
    .top { display: flex; justify-content: space-between; }
    strong { font-weight: 500; line-height: 1.35; }
    .chain { display: flex; flex-wrap: wrap; gap: 4px; font-size: 11px; }
    .chain span { color: var(--muted); } .chain span + span::before { content: '→ '; }
    .meta { font-size: 12px; }
    .none { color: var(--muted); text-align: center; }
  `,
})
export class IncidentsPage implements OnInit {
  private readonly api = inject(Api);
  private readonly live = inject(Live);
  private readonly destroyRef = inject(DestroyRef);

  protected readonly statusLabel = STATUS_LABEL;
  protected readonly tacticLabel = TACTIC_LABEL;
  protected readonly ago = ago;
  protected readonly incidents = signal<Incident[]>([]);
  protected readonly showClosed = signal(false);

  protected readonly columns = computed<IncidentStatus[]>(() =>
    this.showClosed() ? [...COLUMNS, 'resolved', 'false_positive'] : COLUMNS,
  );
  protected readonly byStatus = computed(() => {
    const groups: Partial<Record<IncidentStatus, Incident[]>> = {};
    for (const i of this.incidents()) (groups[i.status] ??= []).push(i);
    return groups;
  });

  ngOnInit(): void {
    this.load();
    const sub = this.live.messages
      .pipe(filter((m) => m.kind !== 'events'), debounceTime(800))
      .subscribe(() => this.load());
    this.destroyRef.onDestroy(() => sub.unsubscribe());
  }

  private load(): void {
    this.api.incidents().subscribe((list) => this.incidents.set(list));
  }
}

import { JsonPipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, DestroyRef, OnInit, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { filter } from 'rxjs';
import { Api, Live } from '../core/api';
import { TACTIC_LABEL, attackUrl, clock } from '../core/format';
import { Alert } from '../core/models';
import { SevBadge } from '../shared/sev-badge';

@Component({
  selector: 'app-alerts',
  imports: [FormsModule, RouterLink, SevBadge, JsonPipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="page-head">
      <div><h1>Alertas</h1><p>Disparos de regras, correlações e anomalias.</p></div>
    </div>

    <div class="filters">
      <input placeholder="Buscar título, IP, usuário ou host" [(ngModel)]="q" (keyup.enter)="load()" />
      <select [(ngModel)]="severity" (change)="load()">
        <option value="">Todas as severidades</option>
        <option value="critical">Crítica</option>
        <option value="high">Alta</option>
        <option value="medium">Média</option>
        <option value="low">Baixa</option>
      </select>
      <button class="btn" (click)="load()">Filtrar</button>
    </div>

    <div class="layout" [class.open]="selected()">
      <div class="panel flush">
        <table class="grid">
          <thead><tr><th>Horário</th><th>Severidade</th><th>Alerta</th><th>Entidades</th><th>Regra</th></tr></thead>
          <tbody>
            @for (a of alerts(); track a.id) {
              <tr class="click" (click)="open(a)" [class.sel]="selected()?.id === a.id">
                <td class="mono muted nowrap">{{ clock(a.ts) }}</td>
                <td><app-sev [severity]="a.severity" /></td>
                <td>{{ a.title }}</td>
                <td class="mono small">
                  @if (a.src_ip) { <span class="tag">{{ a.src_ip }}</span> }
                  @if (a.user) { <span class="tag">{{ a.user }}</span> }
                  @if (a.host) { <span class="tag">{{ a.host }}</span> }
                </td>
                <td class="mono muted">{{ a.rule_id }}</td>
              </tr>
            } @empty { <tr><td colspan="5" class="empty">Nenhum alerta com esses filtros.</td></tr> }
          </tbody>
        </table>
      </div>

      @if (selected(); as s) {
        <aside class="panel detail">
          <button class="close" (click)="selected.set(null)" aria-label="Fechar">×</button>
          <app-sev [severity]="s.severity" />
          <h3>{{ s.title }}</h3>
          <p>{{ s.description }}</p>
          <dl>
            <dt>Regra</dt><dd class="mono">{{ s.rule_id }}</dd>
            @if (s.tactic) { <dt>Tática</dt><dd>{{ tacticLabel[s.tactic] ?? s.tactic }}</dd> }
            @if (s.mitre.length) {
              <dt>ATT&CK</dt>
              <dd>@for (t of s.mitre; track t) { <a class="tag" [href]="attackUrl(t)" target="_blank" rel="noopener">{{ t }}</a> }</dd>
            }
            <dt>Incidente</dt>
            <dd>@if (s.incident_id) { <a [routerLink]="['/incidentes', s.incident_id]">#{{ s.incident_id }}</a> } @else { — }</dd>
          </dl>
          <h2>Detalhes</h2>
          <pre>{{ s.details | json }}</pre>
          <h2>Eventos de origem</h2>
          @for (e of s.events ?? []; track e.id) {
            <div class="ev mono"><span class="muted">{{ clock(e.ts) }}</span> {{ e.host }} · {{ e.message }}</div>
          } @empty { <p class="muted">Carregando…</p> }
        </aside>
      }
    </div>
  `,
  styles: `
    .filters input { flex: 1; min-width: 220px; }
    .layout { display: grid; grid-template-columns: 1fr; gap: 12px; }
    .layout.open { grid-template-columns: 1fr 400px; }
    .flush { padding: 0; overflow-x: auto; }
    .nowrap { white-space: nowrap; }
    .small .tag { font-size: 11px; }
    tr.sel td { background: var(--hover); }
    .detail { position: sticky; top: 16px; align-self: start; max-height: calc(100vh - 32px); overflow: auto; }
    .close { float: right; background: none; border: 0; font-size: 22px; line-height: 1; cursor: pointer; color: var(--muted); }
    h3 { margin: 8px 0 6px; font-size: 16px; }
    dl { display: grid; grid-template-columns: 90px 1fr; gap: 6px 10px; font-size: 13px; margin: 14px 0 18px; }
    dt { color: var(--muted); } dd { margin: 0; }
    pre { background: var(--bg); border: 1px solid var(--line); padding: 10px; font: 12px var(--mono); overflow: auto; margin: 0 0 18px; }
    .ev { font-size: 12px; padding: 5px 0; border-bottom: 1px dashed var(--line); word-break: break-word; }
    @media (max-width: 1100px) { .layout.open { grid-template-columns: minmax(0, 1fr); } .detail { position: static; max-height: none; } }
  `,
})
export class AlertsPage implements OnInit {
  private readonly api = inject(Api);
  private readonly live = inject(Live);
  private readonly destroyRef = inject(DestroyRef);

  protected readonly clock = clock;
  protected readonly attackUrl = attackUrl;
  protected readonly tacticLabel = TACTIC_LABEL;
  protected readonly alerts = signal<Alert[]>([]);
  protected readonly selected = signal<Alert | null>(null);
  protected q = '';
  protected severity = '';

  ngOnInit(): void {
    this.load();
    const sub = this.live.messages.pipe(filter((m) => m.kind === 'alert')).subscribe((m) => {
      const a = m.data as Alert;
      if (!this.severity || this.severity === a.severity) this.alerts.update((list) => [a, ...list]);
    });
    this.destroyRef.onDestroy(() => sub.unsubscribe());
  }

  load(): void {
    this.api.alerts({ q: this.q.trim(), severity: this.severity, limit: 200 }).subscribe((list) => this.alerts.set(list));
  }

  open(a: Alert): void {
    this.selected.set(a);
    this.api.alert(a.id).subscribe((full) => this.selected.set(full));
  }
}

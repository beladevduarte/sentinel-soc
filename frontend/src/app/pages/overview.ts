import { ChangeDetectionStrategy, Component, DestroyRef, OnInit, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Subscription, debounceTime, filter } from 'rxjs';
import { Api, Live } from '../core/api';
import { TACTIC_LABEL, ago, attackUrl, duration } from '../core/format';
import { Alert, Overview, Severity } from '../core/models';
import { HourBars } from '../shared/hour-bars';
import { SevBadge } from '../shared/sev-badge';

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];

@Component({
  selector: 'app-overview',
  imports: [RouterLink, HourBars, SevBadge],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="page-head">
      <div>
        <h1>Visão geral</h1>
        <p>Últimas 24 horas. Atualiza sozinho quando chega alerta novo.</p>
      </div>
    </div>

    @if (data(); as d) {
      <section class="kpis">
        <div class="panel kpi"><h2>Eventos</h2><b>{{ d.events.toLocaleString('pt-BR') }}</b></div>
        <div class="panel kpi"><h2>Alertas</h2><b>{{ d.alerts }}</b>
          <div class="split">
            @for (s of severities; track s) {
              @if (d.alerts_by_severity[s]) { <span [class]="'sev-' + s">{{ d.alerts_by_severity[s] }}</span> }
            }
          </div>
        </div>
        <a class="panel kpi" routerLink="/incidentes"><h2>Incidentes abertos</h2><b>{{ d.open_incidents }}</b>
          <div class="split">
            @for (s of severities; track s) {
              @if (d.open_by_severity[s]) { <span [class]="'sev-' + s">{{ d.open_by_severity[s] }}</span> }
            }
          </div>
        </a>
        <div class="panel kpi"><h2>MTTR (30 dias)</h2><b>{{ mttr() }}</b></div>
      </section>

      <section class="row">
        <div class="panel wide"><h2>Alertas por hora</h2><app-hour-bars [data]="d.timeline" /></div>
        <div class="panel">
          <h2>Entidades de maior risco</h2>
          @for (e of d.risky_entities; track e.kind + e.value) {
            <div class="risk">
              <span class="kind">{{ e.kind }}</span>
              <span class="mono">{{ e.value }}</span>
              <span class="bar"><i [style.width.%]="(e.score / maxRisk()) * 100"></i></span>
              <span class="mono score">{{ e.score }}</span>
            </div>
          } @empty { <p class="empty">Sem alertas na janela.</p> }
        </div>
      </section>

      <section class="row">
        <div class="panel wide">
          <h2>Alertas ao vivo</h2>
          <table class="grid">
            <tbody>
              @for (a of feed(); track a.id) {
                <tr class="click" [routerLink]="a.incident_id ? ['/incidentes', a.incident_id] : ['/alertas']" [class.fresh]="a.id > baseline">
                  <td class="mono muted when">{{ ago(a.ts) }}</td>
                  <td><app-sev [severity]="a.severity" /></td>
                  <td>{{ a.title }}</td>
                  <td class="mono muted">{{ a.rule_id }}</td>
                </tr>
              } @empty { <tr><td class="empty">Nenhum alerta ainda. Rode o simulador para ver o fluxo.</td></tr> }
            </tbody>
          </table>
        </div>
        <div class="panel">
          <h2>Origens mais ativas</h2>
          @for (s of d.top_sources; track s[0]) {
            <div class="line"><a class="mono" [routerLink]="['/eventos']" [queryParams]="{ ip: s[0] }">{{ s[0] }}</a><span class="mono muted">{{ s[1] }}</span></div>
          } @empty { <p class="empty">—</p> }
          <h2 class="gap">Regras que mais dispararam</h2>
          @for (r of d.top_rules; track r[0]) {
            <div class="line"><span>{{ r[0] }}</span><span class="mono muted">{{ r[1] }}</span></div>
          }
        </div>
      </section>

      <section class="panel">
        <h2>Técnicas MITRE ATT&CK observadas</h2>
        <div class="mitre">
          @for (t of d.mitre; track t[0]) {
            <a class="tech" [href]="attackUrl(t[0])" target="_blank" rel="noopener" [style.--w]="t[1] / maxMitre()">
              <span class="mono">{{ t[0] }}</span><b>{{ t[1] }}</b>
            </a>
          } @empty { <p class="empty">Nenhuma técnica mapeada na janela.</p> }
        </div>
      </section>
    } @else {
      <p class="empty">Carregando…</p>
    }
  `,
  styles: `
    .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 12px; }
    .kpi { text-decoration: none; color: inherit; }
    .kpi b { display: block; font: 600 30px/1.1 var(--mono); }
    .split { display: flex; gap: 10px; margin-top: 6px; font: 12px var(--mono); }
    .split span { color: var(--sev); }
    .row { display: grid; grid-template-columns: 2fr 1fr; gap: 12px; margin-bottom: 12px; }
    .risk { display: grid; grid-template-columns: 38px 1fr 80px 44px; align-items: center; gap: 8px; padding: 5px 0; }
    .kind { font: 10.5px var(--mono); text-transform: uppercase; color: var(--muted); }
    .bar { height: 6px; background: var(--line); }
    .bar i { display: block; height: 100%; background: var(--sev-high); }
    .score { text-align: right; }
    .when { width: 86px; white-space: nowrap; }
    tr.fresh td { animation: flash 2.4s ease-out; }
    @keyframes flash { from { background: color-mix(in srgb, var(--accent) 22%, transparent); } }
    .line { display: flex; justify-content: space-between; gap: 8px; padding: 4px 0; border-bottom: 1px dashed var(--line); }
    .line a { text-decoration: none; }
    .gap { margin-top: 20px; }
    .mitre { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 6px; }
    .tech { display: flex; justify-content: space-between; padding: 8px 10px; color: var(--text); text-decoration: none;
      background: color-mix(in srgb, var(--sev-critical) calc(var(--w) * 45%), var(--panel-2)); border: 1px solid var(--line); }
    @media (max-width: 1000px) { .kpis { grid-template-columns: repeat(2, 1fr); } .row { grid-template-columns: minmax(0, 1fr); } }
  `,
})
export class OverviewPage implements OnInit {
  private readonly api = inject(Api);
  private readonly live = inject(Live);
  private readonly destroyRef = inject(DestroyRef);

  protected readonly severities = SEVERITIES;
  protected readonly ago = ago;
  protected readonly attackUrl = attackUrl;
  protected readonly tacticLabel = TACTIC_LABEL;
  protected readonly data = signal<Overview | null>(null);
  protected readonly feed = signal<Alert[]>([]);
  protected baseline = 0;

  protected readonly mttr = computed(() => duration(this.data()?.mttr_minutes ?? null));
  protected readonly maxRisk = computed(() => Math.max(1, ...(this.data()?.risky_entities ?? []).map((e) => e.score)));
  protected readonly maxMitre = computed(() => Math.max(1, ...(this.data()?.mitre ?? []).map((m) => m[1])));

  ngOnInit(): void {
    this.refresh();
    this.api.alerts({ limit: 15 }).subscribe((list) => {
      this.feed.set(list);
      this.baseline = list[0]?.id ?? 0;
    });
    const subs: Subscription[] = [
      this.live.messages.pipe(filter((m) => m.kind === 'alert')).subscribe((m) => {
        this.feed.update((list) => [m.data as Alert, ...list].slice(0, 15));
      }),
      // Rajada de eventos não deve virar rajada de consultas.
      this.live.messages.pipe(debounceTime(1500)).subscribe(() => this.refresh()),
    ];
    this.destroyRef.onDestroy(() => subs.forEach((s) => s.unsubscribe()));
  }

  private refresh(): void {
    this.api.overview().subscribe((d) => this.data.set(d));
  }
}

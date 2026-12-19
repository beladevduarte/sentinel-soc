import { ChangeDetectionStrategy, Component, computed, effect, inject, input, signal } from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { Api } from '../core/api';
import { CLOSING, NEXT_STATUS, STATUS_LABEL, TACTIC_LABEL, attackUrl, clock } from '../core/format';
import { Incident, IncidentStatus } from '../core/models';
import { SevBadge } from '../shared/sev-badge';

type Entry = { ts: string; kind: 'alert' | 'note'; title: string; sub: string; severity?: string };

@Component({
  selector: 'app-incident-detail',
  imports: [FormsModule, RouterLink, SevBadge],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (incident(); as i) {
      <a routerLink="/incidentes" class="back">← Incidentes</a>
      <div class="page-head">
        <div>
          <div class="muted mono">#{{ i.id }} · aberto {{ clock(i.created_at) }}</div>
          <h1>{{ i.title }}</h1>
        </div>
        <div class="head-actions">
          <app-sev [severity]="i.severity" />
          <span class="status">{{ statusLabel[i.status] }}</span>
          <button class="btn" (click)="download(i.id)">Baixar relatório</button>
        </div>
      </div>

      <div class="cols">
        <div class="main">
          <section class="panel">
            <h2>Linha do tempo</h2>
            <ol class="timeline">
              @for (e of timeline(); track $index) {
                <li [class]="e.kind + (e.severity ? ' sev-' + e.severity : '')">
                  <span class="mono muted">{{ clock(e.ts) }}</span>
                  <div><strong>{{ e.title }}</strong><p>{{ e.sub }}</p></div>
                </li>
              }
            </ol>
          </section>

          <section class="panel">
            <h2>Anotar a investigação</h2>
            <textarea rows="3" [(ngModel)]="note" placeholder="O que foi verificado, o que foi feito, próximos passos"></textarea>
            <button class="btn" (click)="addNote(i.id)" [disabled]="!note.trim()">Registrar</button>
          </section>
        </div>

        <aside>
          <section class="panel">
            <h2>Resposta</h2>
            <label>Responsável
              <input [(ngModel)]="assignee" (change)="assign(i.id)" placeholder="ninguém" />
            </label>
            <div class="moves">
              @for (s of next(); track s) {
                <button class="btn" [class.primary]="s === 'contained' || s === 'investigating'" (click)="move(i.id, s)">
                  {{ statusLabel[s] }}
                </button>
              }
            </div>
            @if (closing()) {
              <label>Resolução (obrigatória para fechar)
                <textarea rows="3" [(ngModel)]="resolution"></textarea>
              </label>
              <button class="btn primary" (click)="confirmClose(i.id)" [disabled]="!resolution.trim()">
                Fechar como {{ statusLabel[closing()!] }}
              </button>
            }
            @if (error()) { <p class="err">{{ error() }}</p> }
            @if (i.resolution) { <p class="res"><span class="muted">Resolução:</span> {{ i.resolution }}</p> }
          </section>

          <section class="panel">
            <h2>Entidades</h2>
            @for (ip of i.entities.ip ?? []; track ip) {
              <div class="ent"><span class="k">ip</span><a class="mono" routerLink="/eventos" [queryParams]="{ ip }">{{ ip }}</a></div>
            }
            @for (u of i.entities.user ?? []; track u) {
              <div class="ent"><span class="k">usuário</span><a class="mono" routerLink="/eventos" [queryParams]="{ user: u }">{{ u }}</a></div>
            }
            @for (h of i.entities.host ?? []; track h) {
              <div class="ent"><span class="k">host</span><a class="mono" routerLink="/eventos" [queryParams]="{ host: h }">{{ h }}</a></div>
            }
          </section>

          <section class="panel">
            <h2>Cadeia de ataque</h2>
            <div class="chain">
              @for (t of i.tactics; track t) { <span>{{ tacticLabel[t] ?? t }}</span> } @empty { <span class="muted">—</span> }
            </div>
            <h2 class="gap">Técnicas</h2>
            @for (t of i.mitre; track t) { <a class="tag" [href]="attackUrl(t)" target="_blank" rel="noopener">{{ t }}</a> }
          </section>
        </aside>
      </div>
    } @else {
      <p class="empty">Carregando…</p>
    }
  `,
  styles: `
    .back { display: inline-block; margin-bottom: 10px; color: var(--muted); text-decoration: none; font-size: 13px; }
    .head-actions { display: flex; align-items: center; gap: 14px; }
    .status { font: 12px var(--mono); padding: 3px 8px; border: 1px solid var(--line); }
    .cols { display: grid; grid-template-columns: 1fr 340px; gap: 12px; }
    .main, aside { display: grid; gap: 12px; align-content: start; }
    .timeline { list-style: none; margin: 0; padding: 0; }
    .timeline li { display: grid; grid-template-columns: 130px 1fr; gap: 12px; padding: 10px 0 10px 14px; border-left: 2px solid var(--line); position: relative; }
    .timeline li::before { content: ''; position: absolute; left: -5px; top: 15px; width: 8px; height: 8px; background: var(--muted); }
    .timeline li.alert::before { background: var(--sev); }
    .timeline li.note::before { border-radius: 50%; background: var(--accent); }
    .timeline p { margin: 2px 0 0; color: var(--muted); font-size: 13px; white-space: pre-wrap; }
    strong { font-weight: 500; }
    textarea, input { width: 100%; margin: 6px 0 10px; }
    label { display: block; font-size: 13px; color: var(--muted); }
    .moves { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
    .err { color: var(--sev-critical); font-size: 13px; }
    .res { font-size: 13px; }
    .ent { display: flex; gap: 10px; padding: 4px 0; }
    .k { width: 60px; font: 11px var(--mono); color: var(--muted); text-transform: uppercase; padding-top: 2px; }
    .chain { display: flex; flex-wrap: wrap; gap: 4px; font-size: 13px; }
    .chain span + span::before { content: '→ '; color: var(--muted); }
    .gap { margin-top: 16px; }
    @media (max-width: 1000px) { .cols { grid-template-columns: minmax(0, 1fr); } }
  `,
})
export class IncidentDetail {
  private readonly api = inject(Api);
  readonly id = input.required<string>();

  protected readonly statusLabel = STATUS_LABEL;
  protected readonly tacticLabel = TACTIC_LABEL;
  protected readonly clock = clock;
  protected readonly attackUrl = attackUrl;
  protected readonly incident = signal<Incident | null>(null);
  protected readonly closing = signal<IncidentStatus | null>(null);
  protected readonly error = signal('');
  protected note = '';
  protected assignee = '';
  protected resolution = '';

  protected readonly next = computed(() => {
    const i = this.incident();
    return i ? NEXT_STATUS[i.status] : [];
  });

  /** Alertas e anotações numa linha só, em ordem de horário. */
  protected readonly timeline = computed<Entry[]>(() => {
    const i = this.incident();
    if (!i) return [];
    const entries: Entry[] = [
      ...(i.alerts ?? []).map((a) => ({
        ts: a.ts, kind: 'alert' as const, severity: a.severity, title: a.title,
        sub: `${a.rule_id} · ${a.description}`,
      })),
      ...(i.notes ?? []).map((n) => ({ ts: n.ts, kind: 'note' as const, title: n.author, sub: n.text })),
    ];
    return entries.sort((a, b) => a.ts.localeCompare(b.ts));
  });

  constructor() {
    effect(() => this.load(Number(this.id())));
  }

  private load(id: number): void {
    this.api.incident(id).subscribe((i) => {
      this.incident.set(i);
      this.assignee = i.assignee;
    });
  }

  move(id: number, status: IncidentStatus): void {
    if (CLOSING.includes(status)) {
      this.closing.set(status);
      return;
    }
    this.update(id, { status });
  }

  confirmClose(id: number): void {
    const status = this.closing();
    if (status) this.update(id, { status, resolution: this.resolution.trim() });
  }

  assign(id: number): void {
    this.update(id, { assignee: this.assignee.trim() });
  }

  addNote(id: number): void {
    this.api.addNote(id, this.note.trim()).subscribe(() => {
      this.note = '';
      this.load(id);
    });
  }

  download(id: number): void {
    this.api.report(id).subscribe((md) => {
      const url = URL.createObjectURL(new Blob([md], { type: 'text/markdown' }));
      const a = Object.assign(document.createElement('a'), { href: url, download: `incidente-${id}.md` });
      a.click();
      URL.revokeObjectURL(url);
    });
  }

  private update(id: number, body: { status?: IncidentStatus; assignee?: string; resolution?: string }): void {
    this.error.set('');
    this.api.updateIncident(id, body).subscribe({
      next: (i) => {
        this.incident.set(i);
        this.closing.set(null);
        this.resolution = '';
      },
      error: (e: HttpErrorResponse) => this.error.set(e.error?.detail ?? 'Não foi possível atualizar.'),
    });
  }
}

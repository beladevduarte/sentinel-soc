import { ChangeDetectionStrategy, Component, OnInit, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { Api } from '../core/api';
import { clock } from '../core/format';
import { SocEvent } from '../core/models';

@Component({
  selector: 'app-events',
  imports: [FormsModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="page-head">
      <div><h1>Eventos</h1><p>Busca nos logs normalizados. Útil para caçar o que as regras não pegaram.</p></div>
    </div>
    <form class="filters" (ngSubmit)="search()">
      <input name="q" [(ngModel)]="f.q" placeholder="Texto da mensagem" />
      <input name="ip" [(ngModel)]="f.ip" placeholder="IP de origem" class="short" />
      <input name="user" [(ngModel)]="f.user" placeholder="Usuário" class="short" />
      <input name="host" [(ngModel)]="f.host" placeholder="Host" class="short" />
      <select name="action" [(ngModel)]="f.action">
        <option value="">Qualquer ação</option>
        @for (a of actions; track a) { <option [value]="a">{{ a }}</option> }
      </select>
      <button class="btn primary" type="submit">Buscar</button>
    </form>
    <div class="panel flush">
      <table class="grid">
        <thead><tr><th>Horário</th><th>Fonte</th><th>Host</th><th>Ação</th><th>Usuário</th><th>Origem</th><th>Mensagem</th></tr></thead>
        <tbody>
          @for (e of events(); track e.id) {
            <tr [class.fail]="e.outcome === 'failure'">
              <td class="mono muted nowrap">{{ clock(e.ts) }}</td>
              <td class="mono">{{ e.source }}</td>
              <td class="mono">{{ e.host }}</td>
              <td class="mono">{{ e.action }}</td>
              <td class="mono">{{ e.user }}</td>
              <td class="mono">{{ e.src_ip }}</td>
              <td class="msg">{{ e.message }}</td>
            </tr>
          } @empty { <tr><td colspan="7" class="empty">Nada encontrado.</td></tr> }
        </tbody>
      </table>
    </div>
  `,
  styles: `
    .filters input:first-child { flex: 1; min-width: 200px; }
    .short { width: 150px; }
    .flush { padding: 0; overflow-x: auto; }
    .nowrap { white-space: nowrap; }
    .msg { font: 12px var(--mono); color: var(--muted); word-break: break-word; }
    tr.fail td:nth-child(4) { color: var(--sev-high); }
  `,
})
export class EventsPage implements OnInit {
  private readonly api = inject(Api);
  private readonly route = inject(ActivatedRoute);
  private readonly router = inject(Router);

  protected readonly clock = clock;
  protected readonly actions = [
    'login_failed', 'login_success', 'sudo', 'sudo_denied', 'user_created', 'group_member_added',
    'process_created', 'audit_log_cleared', 'http_request', 'wazuh_alert',
  ];
  protected readonly events = signal<SocEvent[]>([]);
  protected f = { q: '', ip: '', user: '', host: '', action: '' };

  ngOnInit(): void {
    const p = this.route.snapshot.queryParamMap;
    this.f = { q: p.get('q') ?? '', ip: p.get('ip') ?? '', user: p.get('user') ?? '', host: p.get('host') ?? '', action: p.get('action') ?? '' };
    this.load();
  }

  search(): void {
    const queryParams = Object.fromEntries(Object.entries(this.f).filter(([, v]) => v));
    this.router.navigate([], { queryParams });
    this.load();
  }

  private load(): void {
    this.api.events(this.f).subscribe((list) => this.events.set(list));
  }
}

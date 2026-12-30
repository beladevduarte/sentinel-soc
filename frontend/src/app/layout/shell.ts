import { ChangeDetectionStrategy, Component, DestroyRef, OnInit, inject, signal } from '@angular/core';
import { Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { Live, Session } from '../core/api';
import { DEMO } from '../demo/demo-mode';
import { Alert } from '../core/models';
import { SevBadge } from '../shared/sev-badge';

@Component({
  selector: 'app-shell',
  imports: [RouterOutlet, RouterLink, RouterLinkActive, SevBadge],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <aside class="rail">
      <div class="brand">
        <svg viewBox="0 0 32 32" aria-hidden="true">
          <path d="M16 5 26 9v7c0 6-4.3 10-10 11.5C10.3 26 6 22 6 16V9z" />
          <circle cx="16" cy="16" r="3" />
        </svg>
        <span>Sentinel<b>SOC</b></span>
      </div>
      <nav>
        <a routerLink="/visao-geral" routerLinkActive="on">Visão geral</a>
        <a routerLink="/alertas" routerLinkActive="on">Alertas</a>
        <a routerLink="/incidentes" routerLinkActive="on">Incidentes</a>
        <a routerLink="/eventos" routerLinkActive="on">Eventos</a>
        <a routerLink="/regras" routerLinkActive="on">Regras</a>
      </nav>
      <div class="foot">
        <div class="link" [class.up]="live.connected()">
          <i></i>{{ live.connected() ? 'Stream conectado' : 'Reconectando…' }}
        </div>
        <div class="who">
          <span>{{ session.analyst() }}</span>
          <button type="button" (click)="logout()">sair</button>
        </div>
      </div>
    </aside>

    <main>
      @if (demo) {
        <p class="demo">Demonstração com um ataque do simulador, gravado da API. As mudanças somem ao recarregar. <a href="https://github.com/beladevduarte/sentinel-soc" target="_blank" rel="noopener">Código no GitHub</a></p>
      }
      <router-outlet />
    </main>

    @if (toast(); as t) {
      <a class="toast" [class]="'toast sev-' + t.severity" [routerLink]="t.incident_id ? ['/incidentes', t.incident_id] : ['/alertas']"
         (click)="toast.set(null)">
        <app-sev [severity]="t.severity" />
        <span>{{ t.title }}</span>
      </a>
    }
  `,
  styles: `
    .demo { margin: 0 0 18px; padding: 8px 12px; border: 1px solid var(--line); color: var(--muted); font-size: 13px; }
    .demo a { color: var(--text); }
    :host { display: grid; grid-template-columns: 216px 1fr; min-height: 100vh; }
    .rail { position: sticky; top: 0; height: 100vh; display: flex; flex-direction: column;
      border-right: 1px solid var(--line); background: var(--panel); padding: 18px 0; }
    .brand { display: flex; align-items: center; gap: 10px; padding: 0 20px 22px; font-family: var(--mono);
      font-size: 14px; letter-spacing: .04em; }
    .brand b { color: var(--accent); font-weight: 600; margin-left: 4px; }
    .brand svg { width: 26px; height: 26px; fill: none; stroke: var(--accent); stroke-width: 2.2; }
    .brand circle { fill: var(--accent); stroke: none; }
    nav { display: flex; flex-direction: column; }
    nav a { padding: 9px 20px; color: var(--muted); text-decoration: none; border-left: 2px solid transparent; }
    nav a:hover { color: var(--text); background: var(--hover); }
    nav a.on { color: var(--text); border-left-color: var(--accent); background: var(--hover); }
    .foot { margin-top: auto; padding: 0 20px; display: grid; gap: 12px; font-size: 12px; color: var(--muted); }
    .link { display: flex; align-items: center; gap: 8px; font-family: var(--mono); }
    .link i { width: 7px; height: 7px; border-radius: 50%; background: var(--sev-high); }
    .link.up i { background: var(--ok); box-shadow: 0 0 0 3px color-mix(in srgb, var(--ok) 25%, transparent); }
    .who { display: flex; justify-content: space-between; }
    .who button { background: none; border: 0; color: var(--muted); cursor: pointer; padding: 0; text-decoration: underline; }
    main { min-width: 0; padding: 24px 28px 48px; }
    .toast { position: fixed; right: 20px; bottom: 20px; display: flex; align-items: center; gap: 10px;
      max-width: 420px; padding: 12px 14px; background: var(--panel-2); border: 1px solid var(--line);
      border-left: 3px solid var(--sev); color: var(--text); text-decoration: none; animation: in .2s ease-out; }
    @keyframes in { from { transform: translateY(8px); opacity: 0; } }
    @media (max-width: 860px) {
      :host { grid-template-columns: minmax(0, 1fr); grid-template-rows: auto 1fr; }
      .rail { position: static; height: auto; flex-direction: row; align-items: center; padding: 10px; }
      .brand { padding: 0 10px 0 4px; } nav { flex-direction: row; overflow-x: auto; min-width: 0; }
      nav a { border-left: 0; border-bottom: 2px solid transparent; padding: 8px 10px; }
      nav a.on { border-bottom-color: var(--accent); } .foot { display: none; }
      main { padding: 18px 14px 40px; }
    }
  `,
})
export class Shell implements OnInit {
  protected readonly demo = DEMO;
  protected readonly live = inject(Live);
  protected readonly session = inject(Session);
  private readonly router = inject(Router);
  private readonly destroyRef = inject(DestroyRef);
  protected readonly toast = signal<Alert | null>(null);
  private toastTimer?: ReturnType<typeof setTimeout>;

  ngOnInit(): void {
    this.live.start();
    const sub = this.live.messages.subscribe((m) => {
      // Só alerta alto ou crítico interrompe o analista.
      if (m.kind === 'alert' && (m.data.severity === 'high' || m.data.severity === 'critical')) {
        this.toast.set(m.data);
        clearTimeout(this.toastTimer);
        this.toastTimer = setTimeout(() => this.toast.set(null), 7000);
      }
    });
    this.destroyRef.onDestroy(() => {
      sub.unsubscribe();
      this.live.stop();
    });
  }

  logout(): void {
    this.live.stop();
    this.session.logout();
    this.router.navigate(['/entrar']);
  }
}

import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router } from '@angular/router';
import { Api, Session } from '../core/api';

@Component({
  selector: 'app-login',
  imports: [FormsModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <form class="panel" (ngSubmit)="enter()">
      <h1>Sentinel SOC</h1>
      <p class="muted">Console do analista. O token fica só nesta aba.</p>
      <label>Seu nome <input name="analyst" [(ngModel)]="analyst" required autocomplete="username" /></label>
      <label>Token de analista
        <input name="token" type="password" [(ngModel)]="token" autocomplete="current-password" placeholder="vazio em modo desenvolvimento" />
      </label>
      @if (error()) { <p class="err">{{ error() }}</p> }
      <button class="btn primary" type="submit" [disabled]="busy() || !analyst">Entrar</button>
    </form>
  `,
  styles: `
    :host { min-height: 100vh; display: grid; place-items: center; padding: 20px; }
    form { width: min(380px, 100%); display: grid; gap: 14px; padding: 28px; }
    p { margin: 0; }
    label { display: grid; gap: 6px; font-size: 13px; color: var(--muted); }
    .err { color: var(--sev-critical); font-size: 13px; }
  `,
})
export class Login {
  private readonly api = inject(Api);
  private readonly session = inject(Session);
  private readonly router = inject(Router);
  protected analyst = this.session.analyst();
  protected token = '';
  protected readonly busy = signal(false);
  protected readonly error = signal('');

  async enter(): Promise<void> {
    this.busy.set(true);
    this.error.set('');
    this.session.login(this.token.trim(), this.analyst.trim());
    try {
      if (await this.api.check()) {
        await this.router.navigate(['/visao-geral']);
      } else {
        this.session.logout();
        this.error.set('Token recusado pela API.');
      }
    } catch {
      this.session.logout();
      this.error.set('A API não respondeu. Ela está rodando na porta 8000?');
    } finally {
      this.busy.set(false);
    }
  }
}

import { HttpClient, HttpErrorResponse, HttpHeaders, HttpParams } from '@angular/common/http';
import { Injectable, inject, signal } from '@angular/core';
import { Observable, Subject, firstValueFrom } from 'rxjs';
import { Alert, Incident, IncidentStatus, Note, Overview, Rule, SocEvent } from './models';

const TOKEN_KEY = 'sentinel.token';
const ANALYST_KEY = 'sentinel.analyst';

/** Token e nome do analista ficam no sessionStorage: somem ao fechar a aba. */
@Injectable({ providedIn: 'root' })
export class Session {
  readonly token = signal(sessionStorage.getItem(TOKEN_KEY) ?? '');
  readonly analyst = signal(sessionStorage.getItem(ANALYST_KEY) ?? '');

  login(token: string, analyst: string): void {
    sessionStorage.setItem(TOKEN_KEY, token);
    sessionStorage.setItem(ANALYST_KEY, analyst);
    this.token.set(token);
    this.analyst.set(analyst);
  }

  logout(): void {
    sessionStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(ANALYST_KEY);
    this.token.set('');
    this.analyst.set('');
  }
}

@Injectable({ providedIn: 'root' })
export class Api {
  private readonly http = inject(HttpClient);
  private readonly session = inject(Session);

  private headers(): HttpHeaders {
    let h = new HttpHeaders({ 'X-Analyst': this.session.analyst() || 'analista' });
    if (this.session.token()) h = h.set('Authorization', `Bearer ${this.session.token()}`);
    return h;
  }

  private get<T>(url: string, params: Record<string, string | number | boolean> = {}): Observable<T> {
    let p = new HttpParams();
    for (const [k, v] of Object.entries(params)) if (v !== '' && v !== undefined) p = p.set(k, String(v));
    return this.http.get<T>(url, { headers: this.headers(), params: p });
  }

  /** Confere o token antes de entrar. Com token pessoal, o nome que vale é o do dono do token. */
  async check(): Promise<boolean> {
    try {
      const { name } = await firstValueFrom(this.get<{ name: string }>('/api/v1/me'));
      this.session.login(this.session.token(), name);
      return true;
    } catch (err) {
      if (err instanceof HttpErrorResponse && err.status === 401) return false;
      throw err;
    }
  }

  overview(hours = 24) {
    return this.get<Overview>('/api/v1/stats/overview', { hours });
  }
  alerts(filters: { severity?: string; q?: string; rule_id?: string; limit?: number } = {}) {
    return this.get<Alert[]>('/api/v1/alerts', filters);
  }
  alert(id: number) {
    return this.get<Alert>(`/api/v1/alerts/${id}`);
  }
  incidents(filters: { status?: string; severity?: string; open_only?: boolean } = {}) {
    return this.get<Incident[]>('/api/v1/incidents', filters);
  }
  incident(id: number) {
    return this.get<Incident>(`/api/v1/incidents/${id}`);
  }
  updateIncident(id: number, body: { status?: IncidentStatus; assignee?: string; resolution?: string }) {
    return this.http.patch<Incident>(`/api/v1/incidents/${id}`, body, { headers: this.headers() });
  }
  addNote(id: number, text: string) {
    return this.http.post<Note>(`/api/v1/incidents/${id}/notes`, { text }, { headers: this.headers() });
  }
  report(id: number) {
    return this.http.get(`/api/v1/incidents/${id}/report`, { headers: this.headers(), responseType: 'text' });
  }
  events(filters: { q?: string; user?: string; ip?: string; host?: string; action?: string }) {
    return this.get<SocEvent[]>('/api/v1/events', filters);
  }
  rules() {
    return this.get<Rule[]>('/api/v1/rules');
  }
  ticket() {
    return this.http.post<{ ticket: string }>('/api/v1/stream/ticket', {}, { headers: this.headers() });
  }
}

export type LiveMessage =
  | { kind: 'alert'; data: Alert }
  | { kind: 'incident'; data: { id: number; title?: string; severity?: string; status?: string } }
  | { kind: 'events'; data: { count: number } };

/**
 * Conexão SSE com a API. O EventSource não manda cabeçalho, então o painel pede
 * um ticket de uso único e abre o stream com ele. Se a conexão cair, pede outro
 * ticket e reconecta com espera crescente.
 */
@Injectable({ providedIn: 'root' })
export class Live {
  private readonly api = inject(Api);
  private source?: EventSource;
  private retry = 1000;
  private stopped = true;

  readonly connected = signal(false);
  readonly messages = new Subject<LiveMessage>();

  async start(): Promise<void> {
    this.stopped = false;
    this.source?.close();
    try {
      const { ticket } = await firstValueFrom(this.api.ticket());
      const es = new EventSource(`/api/v1/stream?ticket=${encodeURIComponent(ticket)}`);
      this.source = es;
      es.onopen = () => {
        this.connected.set(true);
        this.retry = 1000;
      };
      for (const kind of ['alert', 'incident', 'events'] as const) {
        es.addEventListener(kind, (e) => this.messages.next({ kind, data: JSON.parse((e as MessageEvent).data) }));
      }
      es.onerror = () => {
        this.connected.set(false);
        es.close();
        this.schedule();
      };
    } catch {
      this.connected.set(false);
      this.schedule();
    }
  }

  stop(): void {
    this.stopped = true;
    this.source?.close();
    this.connected.set(false);
  }

  private schedule(): void {
    if (this.stopped) return;
    setTimeout(() => this.start(), this.retry);
    this.retry = Math.min(this.retry * 2, 30000);
  }
}

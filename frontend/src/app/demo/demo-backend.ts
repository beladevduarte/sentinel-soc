import { HttpParams } from '@angular/common/http';
import { CLOSING, NEXT_STATUS } from '../core/format';
import { Alert, Incident, IncidentStatus, Note, Overview, Rule, Severity, SocEvent } from '../core/models';

export interface Snapshot {
  recordedAt: string;
  overview: Overview;
  rules: Rule[];
  events: SocEvent[];
  incidents: Incident[];
  alerts: Record<string, Alert>;
  incidentDetail: Record<string, Incident>;
  reports: Record<string, string>;
}

export interface DemoReply {
  body: unknown;
  headers?: Record<string, string>;
}

export class DemoError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

interface Change {
  status?: IncidentStatus;
  assignee?: string;
  resolution?: string;
}

type Query = (key: string) => string;

/** Alertas que ficam de fora no começo e chegam "ao vivo". */
export const HELD_BACK = 7;

const ISO = /(\d{4}-\d{2}-\d{2})([T ])(\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)/g;

/** Traz os horários da gravação para agora, mantendo a distância entre eles. */
export function shiftTimes(text: string, recordedAt: string, now: Date): string {
  const delta = now.getTime() - Date.parse(recordedAt);
  return text.replace(ISO, (_, day: string, sep: string, time: string) => {
    const moved = new Date(Date.parse(`${day}T${time}Z`) + delta).toISOString();
    return moved.slice(0, 10) + sep + moved.slice(11, 11 + Math.min(time.length, 8));
  });
}

/** Faz o papel da API no navegador: consultas sobre a gravação, mudanças só em memória. */
export class DemoBackend {
  private readonly data: Snapshot;
  private readonly held: Alert[];
  private noteId = 1000;

  constructor(text: string, now = new Date()) {
    this.data = JSON.parse(shiftTimes(text, (JSON.parse(text) as Snapshot).recordedAt, now));
    const ordered = Object.values(this.data.alerts).sort((a, b) => a.id - b.id);
    this.held = ordered.slice(Math.max(0, ordered.length - HELD_BACK));
  }

  releaseNext(): Alert | undefined {
    return this.held.shift();
  }

  handle(method: string, path: string, params: HttpParams, body: unknown): DemoReply {
    const q: Query = (k) => params.get(k) ?? '';
    const [, resource, id, sub] = path.split('/');
    if (method === 'PATCH' && resource === 'incidents') return { body: this.update(id, body as Change) };
    if (method === 'POST' && sub === 'notes') return { body: this.note(id, 'note', (body as { text: string }).text) };
    switch (resource) {
      case 'rules':
        return { body: this.data.rules };
      case 'stats':
        return { body: this.overview() };
      case 'events':
        return { body: this.events(q) };
      case 'alerts':
        return { body: id ? this.found(this.data.alerts[id]) : this.alerts(q) };
      case 'incidents':
        if (sub === 'report') return { body: this.found(this.data.reports[id]) };
        return { body: id ? this.incident(id) : this.incidents(q) };
    }
    throw new DemoError(404, 'não disponível na demonstração');
  }

  private found<T>(value: T | undefined): T {
    if (value === undefined) throw new DemoError(404, 'não encontrado');
    return value;
  }

  private isHeld(alert: Alert): boolean {
    return this.held.some((a) => a.id === alert.id);
  }

  private visible(): Alert[] {
    return Object.values(this.data.alerts).filter((a) => !this.isHeld(a));
  }

  private alerts(q: Query): Alert[] {
    const text = q('q').toLowerCase();
    return this.visible()
      .filter((a) => !q('severity') || a.severity === q('severity'))
      .filter((a) => !q('rule_id') || a.rule_id === q('rule_id'))
      .filter((a) => !text || [a.title, a.src_ip, a.user, a.host].some((v) => v.toLowerCase().includes(text)))
      .sort((a, b) => b.ts.localeCompare(a.ts) || b.id - a.id)
      .slice(0, Number(q('limit')) || 100);
  }

  private events(q: Query): SocEvent[] {
    const text = q('q').toLowerCase();
    return this.data.events
      .filter((e) => !q('user') || e.user === q('user'))
      .filter((e) => !q('ip') || e.src_ip === q('ip'))
      .filter((e) => !q('host') || e.host === q('host'))
      .filter((e) => !q('action') || e.action === q('action'))
      .filter((e) => !text || e.message.toLowerCase().includes(text))
      .slice(0, 100);
  }

  /** Incidente só aparece quando o primeiro alerta dele já chegou. */
  private incident(id: string | number): Incident {
    const detail = this.found(this.data.incidentDetail[id]);
    const alerts = (detail.alerts ?? []).filter((a) => !this.isHeld(a));
    if (!alerts.length) throw new DemoError(404, 'não encontrado');
    return { ...detail, alerts, alert_count: alerts.length };
  }

  private incidents(q: Query): Incident[] {
    return Object.values(this.data.incidentDetail)
      .filter((i) => i.alerts?.some((a) => !this.isHeld(a)))
      .map((i) => this.incident(i.id))
      .filter((i) => !q('status') || i.status === q('status'))
      .filter((i) => !q('severity') || i.severity === q('severity'))
      .sort((a, b) => b.updated_at.localeCompare(a.updated_at));
  }

  private overview(): Overview {
    const alerts = this.visible();
    const open = this.incidents(() => '').filter((i) => !CLOSING.includes(i.status));
    return {
      ...this.data.overview,
      alerts: alerts.length,
      alerts_by_severity: bySeverity(alerts),
      open_incidents: open.length,
      open_by_severity: bySeverity(open),
      timeline: this.data.overview.timeline.map((t) =>
        t.hours_ago === 0 ? { ...t, count: Math.max(0, t.count - this.held.length) } : t,
      ),
    };
  }

  private update(id: string, change: Change): Incident {
    const incident = this.found(this.data.incidentDetail[id]);
    if (change.assignee !== undefined && change.assignee !== incident.assignee) {
      incident.assignee = change.assignee;
      this.note(id, 'assignment', `Responsável: ${change.assignee || 'ninguém'}`);
    }
    if (change.status && change.status !== incident.status) {
      const resolution = change.resolution?.trim() ?? '';
      const closing = CLOSING.includes(change.status);
      if (!NEXT_STATUS[incident.status].includes(change.status)) {
        throw new DemoError(422, `não é possível ir de '${incident.status}' para '${change.status}'`);
      }
      if (closing && !resolution) throw new DemoError(422, 'informe a resolução para fechar o incidente');
      this.note(id, 'status', `${incident.status} → ${change.status}${resolution ? `: ${resolution}` : ''}`);
      incident.status = change.status;
      incident.closed_at = closing ? new Date().toISOString() : null;
      if (closing) incident.resolution = resolution;
    }
    return this.incident(id);
  }

  private note(id: string, kind: string, text: string): Note {
    const incident = this.found(this.data.incidentDetail[id]);
    const note: Note = { id: this.noteId++, ts: new Date().toISOString(), author: 'visitante', kind, text };
    incident.notes = [...(incident.notes ?? []), note];
    incident.updated_at = note.ts;
    return note;
  }
}

function bySeverity(items: { severity: Severity }[]): Partial<Record<Severity, number>> {
  const out: Partial<Record<Severity, number>> = {};
  for (const { severity } of items) out[severity] = (out[severity] ?? 0) + 1;
  return out;
}

import { HttpParams } from '@angular/common/http';
import snapshot from '../../demo-data/snapshot.json';
import { Alert, Incident, Overview } from '../core/models';
import { DemoBackend, DemoError, HELD_BACK, shiftTimes } from './demo-backend';

const now = new Date('2027-03-10T15:00:00Z');
const params = (q: Record<string, string> = {}) => new HttpParams({ fromObject: q });

function setup() {
  const backend = new DemoBackend(JSON.stringify(snapshot), now);
  const get = <T>(path: string, q = {}) => backend.handle('GET', path, params(q), null).body as T;
  const patch = (id: number, body: object) => backend.handle('PATCH', `/incidents/${id}`, params(), body).body as Incident;
  return { backend, get, patch };
}

describe('DemoBackend', () => {
  it('traz os horários para agora sem mudar o intervalo entre eles', () => {
    const text = '2026-01-01T10:00:00Z e 2026-01-01 10:05 UTC';
    expect(shiftTimes(text, '2026-01-01T10:10:00Z', now)).toBe('2027-03-10T14:50:00Z e 2027-03-10 14:55 UTC');
  });

  it('solta os últimos alertas aos poucos e mantém os números coerentes', () => {
    const { backend, get } = setup();
    const before = get<Overview>('/stats/overview').alerts;
    expect(before).toBe(Object.keys(snapshot.alerts).length - HELD_BACK);
    backend.releaseNext();
    expect(get<Overview>('/stats/overview').alerts).toBe(before + 1);
    expect(get<Alert[]>('/alerts', { limit: 500 })).toHaveLength(before + 1);
  });

  it('filtra alertas por severidade e texto', () => {
    const { get } = setup();
    const list = get<Alert[]>('/alerts', { severity: 'critical', q: 'deploy' });
    expect(list.length).toBeGreaterThan(0);
    expect(list.every((a) => a.severity === 'critical' && a.title.includes('deploy'))).toBe(true);
  });

  it('segue as mesmas transições da API', () => {
    const { patch } = setup();
    expect(() => patch(1, { status: 'contained' })).toThrow(DemoError);
    expect(patch(1, { status: 'investigating' }).status).toBe('investigating');
    expect(() => patch(1, { status: 'resolved' })).toThrow('informe a resolução');
    const closed = patch(1, { status: 'resolved', resolution: 'Conta bloqueada' });
    expect(closed.closed_at).not.toBeNull();
    expect(closed.notes?.at(-1)?.text).toBe('investigating → resolved: Conta bloqueada');
  });
});

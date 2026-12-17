import { ago, attackUrl, duration, NEXT_STATUS } from './format';

describe('format', () => {
  const now = new Date('2026-12-17T12:00:00Z');

  it('descreve há quanto tempo', () => {
    expect(ago('2026-12-17T11:59:30Z', now)).toBe('agora');
    expect(ago('2026-12-17T11:45:00Z', now)).toBe('há 15 min');
    expect(ago('2026-12-17T09:00:00Z', now)).toBe('há 3 h');
    expect(ago('2026-12-13T12:00:00Z', now)).toBe('há 4 d');
  });

  it('formata o MTTR', () => {
    expect(duration(null)).toBe('—');
    expect(duration(42)).toBe('42 min');
    expect(duration(200)).toBe('3 h 20 min');
    expect(duration(120)).toBe('2 h');
  });

  it('monta o link do ATT&CK com subtécnica', () => {
    expect(attackUrl('T1110.003')).toBe('https://attack.mitre.org/techniques/T1110/003/');
  });

  it('não deixa sair de um incidente fechado sem reabrir', () => {
    expect(NEXT_STATUS.resolved).toEqual(['investigating']);
    expect(NEXT_STATUS.new).not.toContain('contained');
  });
});

import { IncidentStatus, Severity } from './models';

export const SEVERITY_LABEL: Record<Severity, string> = {
  low: 'Baixa',
  medium: 'Média',
  high: 'Alta',
  critical: 'Crítica',
};

export const STATUS_LABEL: Record<IncidentStatus, string> = {
  new: 'Novo',
  triage: 'Triagem',
  investigating: 'Investigando',
  contained: 'Contido',
  resolved: 'Resolvido',
  false_positive: 'Falso positivo',
};

/** Mesmas transições da API (sentinel/incidents.py). */
export const NEXT_STATUS: Record<IncidentStatus, IncidentStatus[]> = {
  new: ['triage', 'investigating', 'false_positive'],
  triage: ['investigating', 'false_positive', 'resolved'],
  investigating: ['contained', 'resolved', 'false_positive'],
  contained: ['resolved', 'investigating'],
  resolved: ['investigating'],
  false_positive: ['triage'],
};

export const CLOSING: IncidentStatus[] = ['resolved', 'false_positive'];

export const TACTIC_LABEL: Record<string, string> = {
  reconnaissance: 'Reconhecimento',
  'initial-access': 'Acesso inicial',
  execution: 'Execução',
  persistence: 'Persistência',
  'privilege-escalation': 'Escalada de privilégio',
  // Nome usado até o ATT&CK v18; ainda aparece em incidentes antigos.
  'defense-evasion': 'Evasão de defesa',
  stealth: 'Ocultação',
  'defense-impairment': 'Sabotagem de defesas',
  'credential-access': 'Acesso a credenciais',
  discovery: 'Descoberta',
  'lateral-movement': 'Movimento lateral',
  collection: 'Coleta',
  'command-and-control': 'Comando e controle',
  exfiltration: 'Exfiltração',
  impact: 'Impacto',
};

/** "há 3 min", "há 2 h", "há 4 d" a partir de um horário ISO em UTC. */
export function ago(iso: string, now: Date = new Date()): string {
  const seconds = Math.max(0, Math.round((now.getTime() - new Date(iso).getTime()) / 1000));
  if (seconds < 60) return 'agora';
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `há ${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `há ${hours} h`;
  return `há ${Math.floor(hours / 24)} d`;
}

export function clock(iso: string): string {
  return new Date(iso).toLocaleString('pt-BR', {
    day: '2-digit',
    month: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

/** MTTR legível: 45 min, 3 h 20 min. */
export function duration(minutes: number | null): string {
  if (minutes === null) return '—';
  if (minutes < 60) return `${Math.round(minutes)} min`;
  const h = Math.floor(minutes / 60);
  const m = Math.round(minutes % 60);
  return m ? `${h} h ${m} min` : `${h} h`;
}

export function attackUrl(technique: string): string {
  return `https://attack.mitre.org/techniques/${technique.replace('.', '/')}/`;
}

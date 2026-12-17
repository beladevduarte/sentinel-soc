export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type IncidentStatus = 'new' | 'triage' | 'investigating' | 'contained' | 'resolved' | 'false_positive';

export interface SocEvent {
  id: number;
  ts: string;
  source: string;
  host: string;
  category: string;
  action: string;
  outcome: string;
  user: string;
  src_ip: string;
  process: string;
  message: string;
  extra: Record<string, unknown>;
}

export interface Alert {
  id: number;
  ts: string;
  rule_id: string;
  title: string;
  description: string;
  severity: Severity;
  score: number;
  mitre: string[];
  tactic: string;
  user: string;
  host: string;
  src_ip: string;
  incident_id: number | null;
  details: Record<string, unknown>;
  event_ids: number[];
  events?: SocEvent[];
}

export interface Note {
  id: number;
  ts: string;
  author: string;
  kind: string;
  text: string;
}

export interface Incident {
  id: number;
  title: string;
  status: IncidentStatus;
  severity: Severity;
  assignee: string;
  entities: Partial<Record<'ip' | 'user' | 'host', string[]>>;
  mitre: string[];
  tactics: string[];
  resolution: string;
  alert_count: number;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
  alerts?: Alert[];
  notes?: Note[];
}

export interface Overview {
  window_hours: number;
  events: number;
  alerts: number;
  alerts_by_severity: Partial<Record<Severity, number>>;
  open_incidents: number;
  open_by_severity: Partial<Record<Severity, number>>;
  mttr_minutes: number | null;
  timeline: { hours_ago: number; count: number }[];
  top_sources: [string, number][];
  top_rules: [string, number][];
  mitre: [string, number][];
  risky_entities: { kind: string; value: string; score: number }[];
}

export interface Rule {
  id: string;
  title: string;
  severity: Severity;
  mitre: string[];
  tactic: string;
  kind: string;
}

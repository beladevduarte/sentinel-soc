"""Agrupamento de alertas em incidentes e fluxo de trabalho do analista."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from sentinel.models import Alert, Incident, IncidentNote, utcnow

SEVERITY_ORDER = ["low", "medium", "high", "critical"]
OPEN_STATUSES = ("new", "triage", "investigating", "contained")
# Transições permitidas. "resolved" e "false_positive" fecham o incidente.
TRANSITIONS = {
    "new": {"triage", "investigating", "false_positive"},
    "triage": {"investigating", "false_positive", "resolved"},
    "investigating": {"contained", "resolved", "false_positive"},
    "contained": {"resolved", "investigating"},
    "resolved": {"investigating"},
    "false_positive": {"triage"},
}
CLOSED = {"resolved", "false_positive"}

# Ordem das táticas no ATT&CK, usada para perceber progressão do ataque.
# A v19 dividiu "defense-evasion" em "stealth" e "defense-impairment". O nome antigo
# continua na lista para ordenar incidentes gravados antes da mudança.
KILL_CHAIN = [
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "defense-evasion", "stealth", "defense-impairment",
    "credential-access", "discovery",
    "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
]


def max_severity(*values: str) -> str:
    return max(values, key=lambda s: SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else 0)


def bump(severity: str) -> str:
    idx = SEVERITY_ORDER.index(severity)
    return SEVERITY_ORDER[min(idx + 1, len(SEVERITY_ORDER) - 1)]


def attach_to_incident(db: Session, alert: Alert, merge_hours: int) -> tuple[Incident, bool]:
    """Coloca o alerta num incidente aberto que compartilhe entidade, ou abre um novo.

    Retorna o incidente e se ele foi criado agora.
    """
    keys = []
    if alert.src_ip:
        keys.append(Alert.src_ip == alert.src_ip)
    if alert.user:
        keys.append(Alert.user == alert.user)
    if alert.host and not keys:
        keys.append(Alert.host == alert.host)

    incident = None
    if keys:
        incident = db.scalars(
            select(Incident).join(Alert, Alert.incident_id == Incident.id).where(
                Incident.status.in_(OPEN_STATUSES),
                Incident.updated_at >= utcnow() - timedelta(hours=merge_hours),
                or_(*keys),
            ).order_by(Incident.updated_at.desc()).limit(1)
        ).first()

    created = incident is None
    if created:
        incident = Incident(title=alert.title, severity=alert.severity, entities={},
                            mitre=[], tactics=[])
        db.add(incident)
        db.flush()
        db.add(IncidentNote(incident_id=incident.id, kind="created",
                            text=f"Incidente aberto pelo alerta {alert.rule_id}."))

    # Compara com os alertas, não com a severidade do incidente: ela pode ter subido pela
    # progressão do ataque, e aí o alerta mais grave nunca daria o nome.
    worst = max_severity("low", *db.scalars(
        select(Alert.severity).where(Alert.incident_id == incident.id, Alert.id != alert.id)))
    alert.incident_id = incident.id
    entities = {k: list(v) for k, v in (incident.entities or {}).items()}
    for kind, value in (("ip", alert.src_ip), ("user", alert.user), ("host", alert.host)):
        if value and value not in entities.setdefault(kind, []):
            entities[kind].append(value)
    incident.entities = entities
    incident.mitre = sorted(set(incident.mitre or []) | set(alert.mitre or []))

    tactics = list(incident.tactics or [])
    new_tactic = bool(alert.tactic) and alert.tactic not in tactics
    if new_tactic:
        tactics.append(alert.tactic)
        tactics.sort(key=lambda t: KILL_CHAIN.index(t) if t in KILL_CHAIN else 99)
    incident.tactics = tactics

    if not created and SEVERITY_ORDER.index(alert.severity) > SEVERITY_ORDER.index(worst):
        incident.title = alert.title  # o alerta mais grave dá nome ao incidente
    severity = max_severity(incident.severity, alert.severity)
    # Três ou mais táticas diferentes no mesmo incidente indicam um ataque
    # avançando pela cadeia, não ruído isolado: sobe um nível.
    if new_tactic and len(tactics) == 3 and severity != "critical":
        severity = bump(severity)
        db.add(IncidentNote(incident_id=incident.id, kind="escalation",
                            text=f"Severidade elevada: ataque passou por {', '.join(tactics)}."))
    incident.severity = severity
    incident.updated_at = utcnow()
    return incident, created


class TransitionError(ValueError):
    pass


def change_status(db: Session, incident: Incident, status: str, author: str,
                  resolution: str = "") -> None:
    if status == incident.status:
        return
    if status not in TRANSITIONS.get(incident.status, set()):
        raise TransitionError(f"não é possível ir de '{incident.status}' para '{status}'")
    if status in CLOSED and not resolution.strip():
        raise TransitionError("informe a resolução para fechar o incidente")
    db.add(IncidentNote(incident_id=incident.id, author=author, kind="status",
                        text=f"{incident.status} → {status}" + (f": {resolution}" if resolution else "")))
    incident.status = status
    incident.updated_at = utcnow()
    if status in CLOSED:
        incident.closed_at = utcnow()
        incident.resolution = resolution
    else:
        incident.closed_at = None

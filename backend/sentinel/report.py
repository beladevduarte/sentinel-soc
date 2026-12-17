"""Relatório do incidente em Markdown, para anexar ao ticket ou mandar ao gestor."""

from __future__ import annotations

from sentinel.models import Event, Incident

STATUS = {"new": "Novo", "triage": "Em triagem", "investigating": "Em investigação",
          "contained": "Contido", "resolved": "Resolvido", "false_positive": "Falso positivo"}


def incident_report(incident: Incident, events: list[Event]) -> str:
    lines = [
        f"# Incidente #{incident.id}: {incident.title}",
        "",
        "| Campo | Valor |",
        "|---|---|",
        f"| Severidade | {incident.severity} |",
        f"| Status | {STATUS.get(incident.status, incident.status)} |",
        f"| Responsável | {incident.assignee or '-'} |",
        f"| Aberto em | {incident.created_at:%Y-%m-%d %H:%M} UTC |",
        f"| Fechado em | {f'{incident.closed_at:%Y-%m-%d %H:%M} UTC' if incident.closed_at else '-'} |",
        f"| Táticas | {', '.join(incident.tactics or []) or '-'} |",
        f"| Técnicas ATT&CK | {', '.join(incident.mitre or []) or '-'} |",
        "",
        "## Entidades envolvidas",
        "",
    ]
    for kind, values in (incident.entities or {}).items():
        lines.append(f"- **{kind}**: {', '.join(values)}")
    lines += ["", "## Alertas", "", "| Horário (UTC) | Regra | Severidade | Descrição |", "|---|---|---|---|"]
    for a in sorted(incident.alerts, key=lambda a: a.ts):
        desc = (a.description or a.title).replace("|", "/")
        lines.append(f"| {a.ts:%Y-%m-%d %H:%M:%S} | {a.rule_id} | {a.severity} | {desc} |")
    lines += ["", "## Linha do tempo dos eventos", ""]
    if events:
        lines += ["| Horário (UTC) | Host | Ação | Usuário | Origem | Mensagem |", "|---|---|---|---|---|---|"]
        for e in events[:200]:
            msg = e.message.replace("|", "/")[:160]
            lines.append(f"| {e.ts:%Y-%m-%d %H:%M:%S} | {e.host} | {e.action} | {e.user} | {e.src_ip} | {msg} |")
    else:
        lines.append("Sem eventos associados.")
    lines += ["", "## Registro da investigação", ""]
    for n in incident.notes:
        lines.append(f"- {n.ts:%Y-%m-%d %H:%M} · {n.author} · {n.text}")
    if incident.resolution:
        lines += ["", "## Resolução", "", incident.resolution]
    return "\n".join(lines) + "\n"

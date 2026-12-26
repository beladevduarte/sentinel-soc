"""Relatório do incidente em Markdown, para anexar ao ticket ou mandar ao gestor."""

from __future__ import annotations

from sentinel.models import Event, Incident

STATUS = {"new": "Novo", "triage": "Em triagem", "investigating": "Em investigação",
          "contained": "Contido", "resolved": "Resolvido", "false_positive": "Falso positivo"}


def _cell(value: str, limit: int | None = None) -> str:
    """Texto vindo de log dentro do Markdown: não pode abrir célula, linha, link nem HTML."""
    text = " ".join(str(value).split())[:limit]
    for char, safe in (("\\", "\\\\"), ("|", "/"), ("<", "&lt;"), ("[", "\\["), ("`", "'")):
        text = text.replace(char, safe)
    return text


def incident_report(incident: Incident, events: list[Event]) -> str:
    lines = [
        f"# Incidente #{incident.id}: {_cell(incident.title)}",
        "",
        "| Campo | Valor |",
        "|---|---|",
        f"| Severidade | {incident.severity} |",
        f"| Status | {STATUS.get(incident.status, incident.status)} |",
        f"| Responsável | {_cell(incident.assignee) or '-'} |",
        f"| Aberto em | {incident.created_at:%Y-%m-%d %H:%M} UTC |",
        f"| Fechado em | {f'{incident.closed_at:%Y-%m-%d %H:%M} UTC' if incident.closed_at else '-'} |",
        f"| Táticas | {', '.join(incident.tactics or []) or '-'} |",
        f"| Técnicas ATT&CK | {', '.join(incident.mitre or []) or '-'} |",
        "",
        "## Entidades envolvidas",
        "",
    ]
    for kind, values in (incident.entities or {}).items():
        lines.append(f"- **{kind}**: {', '.join(_cell(v) for v in values)}")
    lines += ["", "## Alertas", "", "| Horário (UTC) | Regra | Severidade | Descrição |", "|---|---|---|---|"]
    for a in sorted(incident.alerts, key=lambda a: a.ts):
        desc = _cell(a.description or a.title)
        lines.append(f"| {a.ts:%Y-%m-%d %H:%M:%S} | {a.rule_id} | {a.severity} | {desc} |")
    lines += ["", "## Linha do tempo dos eventos", ""]
    if events:
        lines += ["| Horário (UTC) | Host | Ação | Usuário | Origem | Mensagem |", "|---|---|---|---|---|---|"]
        for e in events[:200]:
            fields = (e.host, e.action, e.user, e.src_ip)
            lines.append(f"| {e.ts:%Y-%m-%d %H:%M:%S} | {' | '.join(_cell(f) for f in fields)} "
                         f"| {_cell(e.message, 160)} |")
    else:
        lines.append("Sem eventos associados.")
    lines += ["", "## Registro da investigação", ""]
    for n in incident.notes:
        lines.append(f"- {n.ts:%Y-%m-%d %H:%M} · {_cell(n.author)} · {_cell(n.text)}")
    if incident.resolution:
        lines += ["", "## Resolução", "", incident.resolution]
    return "\n".join(lines) + "\n"

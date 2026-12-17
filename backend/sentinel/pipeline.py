"""Caminho de um evento: grava, aplica regras e correlações, abre incidentes."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import asdict
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.config import Settings
from sentinel.detection.correlation import AlertCandidate, Correlator
from sentinel.detection.geo import GeoIP
from sentinel.detection.rules import Rule, load_rules
from sentinel.incidents import attach_to_incident
from sentinel.models import Alert, Event
from sentinel.parsers import NormalizedEvent

Publisher = Callable[[str, dict[str, Any]], None]


def alert_to_dict(a: Alert) -> dict[str, Any]:
    return {
        "id": a.id, "ts": a.ts.isoformat() + "Z", "rule_id": a.rule_id, "title": a.title,
        "description": a.description, "severity": a.severity, "score": a.score,
        "mitre": a.mitre, "tactic": a.tactic, "user": a.user, "host": a.host,
        "src_ip": a.src_ip, "incident_id": a.incident_id, "details": a.details,
        "event_ids": a.event_ids,
    }


class Pipeline:
    def __init__(self, settings: Settings, rules: list[Rule] | None = None,
                 publish: Publisher | None = None):
        self.settings = settings
        self.rules = rules if rules is not None else load_rules(settings.rules_dir)
        self.correlator = Correlator(settings, GeoIP(settings.geoip_file))
        self.publish: Publisher = publish or (lambda kind, payload: None)

    def ingest(self, db: Session, events: Iterable[NormalizedEvent]) -> dict[str, int]:
        stored: list[Event] = []
        for ne in events:
            ev = Event(**asdict(ne))
            db.add(ev)
            stored.append(ev)
        db.flush()

        # Evento a evento, em ordem de horário: o alerta gravado por um evento é
        # visto pelo seguinte, o que segura duplicatas durante um ataque contínuo.
        new_alerts = []
        for ev in sorted(stored, key=lambda e: e.ts):
            candidates = self._rule_hits(ev) + self.correlator.run(db, ev)
            new_alerts += self._persist_alerts(db, candidates)
        db.commit()

        for alert, incident_created in new_alerts:
            self.publish("alert", alert_to_dict(alert))
            if incident_created:
                self.publish("incident", {"id": alert.incident_id, "title": alert.title,
                                          "severity": alert.severity})
        if stored:
            self.publish("events", {"count": len(stored)})
        return {"events": len(stored), "alerts": len(new_alerts)}

    def _rule_hits(self, ev: Event) -> list[AlertCandidate]:
        data = {
            "source": ev.source, "host": ev.host, "category": ev.category, "action": ev.action,
            "outcome": ev.outcome, "user": ev.user, "src_ip": ev.src_ip, "process": ev.process,
            "message": ev.message, "extra": ev.extra or {},
        }
        hits = []
        for rule in self.rules:
            if not rule.matches(data):
                continue
            mitre = list(rule.mitre) or list((ev.extra or {}).get("mitre", []))
            hits.append(AlertCandidate(
                rule_id=rule.id, title=rule.title, description=rule.description or ev.message,
                severity=rule.severity, ts=ev.ts, mitre=mitre, tactic=rule.tactic,
                user=ev.user, host=ev.host, src_ip=ev.src_ip, event_ids=[ev.id],
                details={"message": ev.message[:500]},
                dedup_key=f"{rule.id}:{ev.id}",
            ))
        return hits

    def _persist_alerts(self, db: Session, candidates: list[AlertCandidate]):
        from sentinel.detection.rules import SEVERITY_SCORE

        created: list[tuple[Alert, bool]] = []
        seen: set[str] = set()
        keys = [c.dedup_key for c in candidates]
        if keys:
            seen |= set(db.scalars(select(Alert.dedup_key).where(Alert.dedup_key.in_(keys))).all())
        for c in candidates:
            if c.dedup_key in seen:
                continue
            seen.add(c.dedup_key)
            alert = Alert(
                ts=c.ts, rule_id=c.rule_id, title=c.title, description=c.description,
                severity=c.severity, score=SEVERITY_SCORE[c.severity], mitre=c.mitre,
                tactic=c.tactic, user=c.user, host=c.host, src_ip=c.src_ip,
                event_ids=c.event_ids, details=c.details, dedup_key=c.dedup_key,
            )
            db.add(alert)
            db.flush()
            _, incident_created = attach_to_incident(db, alert, self.settings.incident_merge_hours)
            db.flush()
            created.append((alert, incident_created))
        return created

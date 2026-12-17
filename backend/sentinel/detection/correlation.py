"""Detecções que dependem de mais de um evento.

As janelas são consultadas no banco em vez de ficar em memória: o resultado não
muda se a API reiniciar ou se houver mais de uma réplica recebendo eventos.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinel.config import Settings
from sentinel.detection.geo import GeoIP, distance_km
from sentinel.models import Alert, Event


@dataclass
class AlertCandidate:
    rule_id: str
    title: str
    severity: str
    ts: datetime
    dedup_key: str
    description: str = ""
    mitre: list[str] = field(default_factory=list)
    tactic: str = ""
    user: str = ""
    host: str = ""
    src_ip: str = ""
    event_ids: list[int] = field(default_factory=list)
    details: dict = field(default_factory=dict)


def _bucket(ts: datetime, minutes: int) -> int:
    return int(ts.timestamp() // (minutes * 60))


def _already_alerted(db: Session, rule_id: str, since: datetime, **fields: str) -> bool:
    """Evita um alerta por evento durante um ataque que continua na mesma janela."""
    stmt = select(func.count()).select_from(Alert).where(Alert.rule_id == rule_id, Alert.ts >= since)
    for name, value in fields.items():
        stmt = stmt.where(getattr(Alert, name) == value)
    return (db.scalar(stmt) or 0) > 0


class Correlator:
    def __init__(self, settings: Settings, geo: GeoIP):
        self.s = settings
        self.geo = geo
        self.tz = ZoneInfo(settings.timezone)

    def run(self, db: Session, ev: Event) -> list[AlertCandidate]:
        out: list[AlertCandidate] = []
        if ev.action == "login_failed" and ev.src_ip:
            out += self.brute_force(db, ev)
            out += self.password_spray(db, ev)
        if ev.action == "login_success" and ev.user:
            out += self.success_after_failures(db, ev)
            out += self.impossible_travel(db, ev)
            out += self.off_hours(ev)
            out += self.new_source_for_user(db, ev)
        if ev.host:
            out += self.volume_spike(db, ev)
        return out

    # --- autenticação ---------------------------------------------------------

    def _failures(self, db: Session, ip: str, start: datetime, end: datetime):
        return select(Event).where(
            Event.action == "login_failed", Event.src_ip == ip, Event.ts >= start, Event.ts <= end
        )

    def brute_force(self, db: Session, ev: Event) -> list[AlertCandidate]:
        window = timedelta(minutes=self.s.brute_force_window_min)
        rows = db.scalars(self._failures(db, ev.src_ip, ev.ts - window, ev.ts)).all()
        if len(rows) < self.s.brute_force_threshold:
            return []
        if _already_alerted(db, "COR-001", ev.ts - window, src_ip=ev.src_ip):
            return []
        users = sorted({r.user for r in rows if r.user})
        return [AlertCandidate(
            rule_id="COR-001", title=f"Força bruta a partir de {ev.src_ip}",
            description=f"{len(rows)} falhas de login em {self.s.brute_force_window_min} min.",
            severity="high", ts=ev.ts, mitre=["T1110.001"], tactic="credential-access",
            src_ip=ev.src_ip, host=ev.host, user=users[0] if len(users) == 1 else "",
            event_ids=[r.id for r in rows][-50:],
            details={"failures": len(rows), "users": users[:20]},
            dedup_key=f"COR-001:{ev.src_ip}:{_bucket(ev.ts, self.s.brute_force_window_min)}",
        )]

    def password_spray(self, db: Session, ev: Event) -> list[AlertCandidate]:
        window = timedelta(minutes=10)
        users = db.scalars(
            select(Event.user).distinct().where(
                Event.action == "login_failed", Event.src_ip == ev.src_ip,
                Event.ts >= ev.ts - window, Event.ts <= ev.ts, Event.user != "",
            )
        ).all()
        if len(users) < self.s.spray_users_threshold:
            return []
        if _already_alerted(db, "COR-002", ev.ts - window, src_ip=ev.src_ip):
            return []
        return [AlertCandidate(
            rule_id="COR-002", title=f"Password spraying a partir de {ev.src_ip}",
            description=f"Falhas para {len(users)} contas diferentes em 10 min: poucas senhas "
                        "testadas contra muitas contas.",
            severity="high", ts=ev.ts, mitre=["T1110.003"], tactic="credential-access",
            src_ip=ev.src_ip, host=ev.host, details={"users": sorted(users)[:30]},
            dedup_key=f"COR-002:{ev.src_ip}:{_bucket(ev.ts, 10)}",
        )]

    def success_after_failures(self, db: Session, ev: Event) -> list[AlertCandidate]:
        if not ev.src_ip:
            return []
        count = db.scalar(
            select(func.count()).select_from(Event).where(
                Event.action == "login_failed", Event.src_ip == ev.src_ip,
                Event.ts >= ev.ts - timedelta(minutes=15), Event.ts <= ev.ts,
            )
        ) or 0
        if count < 5:
            return []
        return [AlertCandidate(
            rule_id="COR-003", title=f"Login bem-sucedido após força bruta: {ev.user}",
            description=f"{count} falhas do mesmo IP nos 15 min anteriores e depois um acesso "
                        "válido. A credencial provavelmente foi descoberta.",
            severity="critical", ts=ev.ts, mitre=["T1110", "T1078"], tactic="credential-access",
            user=ev.user, host=ev.host, src_ip=ev.src_ip, event_ids=[ev.id],
            details={"previous_failures": count},
            dedup_key=f"COR-003:{ev.src_ip}:{ev.user}:{ev.id}",
        )]

    def impossible_travel(self, db: Session, ev: Event) -> list[AlertCandidate]:
        if not ev.src_ip:
            return []
        prev = db.scalars(
            select(Event).where(
                Event.action == "login_success", Event.user == ev.user, Event.id != ev.id,
                Event.src_ip != "", Event.src_ip != ev.src_ip,
                Event.ts >= ev.ts - timedelta(hours=24), Event.ts <= ev.ts,
            ).order_by(Event.ts.desc()).limit(1)
        ).first()
        if prev is None:
            return []
        a, b = self.geo.lookup(prev.src_ip), self.geo.lookup(ev.src_ip)
        if a is None or b is None:
            return []
        km = distance_km(a, b)
        if km < 500:
            return []
        hours = max((ev.ts - prev.ts).total_seconds() / 3600, 1 / 60)
        speed = km / hours
        if speed < self.s.travel_speed_kmh:
            return []
        return [AlertCandidate(
            rule_id="COR-004", title=f"Viagem impossível: {ev.user}",
            description=f"{a.city} → {b.city} ({km:.0f} km) em {hours * 60:.0f} min, "
                        f"o que exigiria {speed:.0f} km/h.",
            severity="high", ts=ev.ts, mitre=["T1078"], tactic="initial-access",
            user=ev.user, host=ev.host, src_ip=ev.src_ip, event_ids=[prev.id, ev.id],
            details={"from": {"ip": prev.src_ip, "city": a.city, "country": a.country},
                     "to": {"ip": ev.src_ip, "city": b.city, "country": b.country},
                     "km": round(km), "kmh": round(speed)},
            dedup_key=f"COR-004:{ev.user}:{prev.id}:{ev.id}",
        )]

    def off_hours(self, ev: Event) -> list[AlertCandidate]:
        if ev.user in self.s.off_hours_allowlist:
            return []
        local = ev.ts.replace(tzinfo=ZoneInfo("UTC")).astimezone(self.tz)
        weekend = self.s.weekend_alerts and local.weekday() >= 5
        outside = not (self.s.business_hours_start <= local.hour < self.s.business_hours_end)
        if not (weekend or outside):
            return []
        when = "no fim de semana" if weekend else f"às {local:%H:%M}"
        return [AlertCandidate(
            rule_id="COR-005", title=f"Acesso fora do horário: {ev.user}",
            description=f"Login {when} (horário local), fora do expediente configurado.",
            severity="low", ts=ev.ts, mitre=["T1078"], tactic="initial-access",
            user=ev.user, host=ev.host, src_ip=ev.src_ip, event_ids=[ev.id],
            details={"local_time": local.isoformat(), "weekend": weekend},
            dedup_key=f"COR-005:{ev.user}:{local:%Y-%m-%d}",
        )]

    # --- comportamento (UEBA simples) -------------------------------------------

    def new_source_for_user(self, db: Session, ev: Event) -> list[AlertCandidate]:
        if not ev.src_ip:
            return []
        since = ev.ts - timedelta(days=30)
        base = select(func.count()).select_from(Event).where(
            Event.action == "login_success", Event.user == ev.user,
            Event.ts >= since, Event.ts < ev.ts, Event.id != ev.id,
        )
        history = db.scalar(base) or 0
        if history < 10:
            return []  # ainda aprendendo o padrão desse usuário
        seen = db.scalar(base.where(Event.src_ip == ev.src_ip)) or 0
        if seen:
            return []
        loc = self.geo.lookup(ev.src_ip)
        where = f" ({loc.city}, {loc.country})" if loc else ""
        return [AlertCandidate(
            rule_id="ANM-001", title=f"Primeiro acesso de {ev.user} a partir de {ev.src_ip}",
            description=f"Nos últimos 30 dias o usuário fez {history} logins e nenhum veio "
                        f"deste endereço{where}.",
            severity="medium", ts=ev.ts, mitre=["T1078"], tactic="initial-access",
            user=ev.user, host=ev.host, src_ip=ev.src_ip, event_ids=[ev.id],
            details={"history_logins": history},
            dedup_key=f"ANM-001:{ev.user}:{ev.src_ip}",
        )]

    def volume_spike(self, db: Session, ev: Event, bucket_min: int = 10) -> list[AlertCandidate]:
        """Volume de eventos do host muito acima do normal (z-score sobre 24 h)."""
        window = timedelta(minutes=bucket_min)
        current = db.scalar(
            select(func.count()).select_from(Event).where(
                Event.host == ev.host, Event.ts > ev.ts - window, Event.ts <= ev.ts
            )
        ) or 0
        if current < 30:
            return []
        if _already_alerted(db, "ANM-002", ev.ts - window, host=ev.host):
            return []
        key = f"ANM-002:{ev.host}:{_bucket(ev.ts, bucket_min)}"
        start = ev.ts - timedelta(hours=24)
        history = db.scalars(
            select(Event.ts).where(
                Event.host == ev.host, Event.ts >= start, Event.ts <= ev.ts - window
            )
        ).all()
        if not history:
            return []
        first = min(history)
        if ev.ts - first < timedelta(hours=6):
            return []  # sem linha de base suficiente
        n_buckets = max(1, int((ev.ts - window - first) / window))
        counts = [0] * n_buckets
        for ts in history:
            idx = min(n_buckets - 1, int((ts - first) / window))
            counts[idx] += 1
        mean = sum(counts) / n_buckets
        std = math.sqrt(sum((c - mean) ** 2 for c in counts) / n_buckets)
        z = (current - mean) / max(std, 1.0)
        if z < 4:
            return []
        return [AlertCandidate(
            rule_id="ANM-002", title=f"Volume anormal de eventos em {ev.host}",
            description=f"{current} eventos em {bucket_min} min; a média do host é "
                        f"{mean:.1f} (z = {z:.1f}).",
            severity="medium", ts=ev.ts, mitre=[], tactic="impact", host=ev.host,
            details={"current": current, "mean": round(mean, 2), "std": round(std, 2),
                     "z": round(z, 2)},
            dedup_key=key,
        )]

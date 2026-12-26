import asyncio
import logging
import secrets
from collections import Counter
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, StreamingResponse
from sqlalchemy import func, or_, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from sentinel import __version__
from sentinel.config import Settings, settings as default_settings
from sentinel.db import Database
from sentinel.incidents import OPEN_STATUSES, TransitionError, change_status
from sentinel.models import Alert, Event, Incident, IncidentNote, utcnow
from sentinel.parsers import (
    parse_generic, parse_nginx_line, parse_syslog_line, parse_wazuh_alert, parse_windows_event,
)
from sentinel.pipeline import Pipeline, alert_to_dict
from sentinel.realtime import EventBus, TicketStore
from sentinel.report import incident_report
from sentinel.schemas import IncidentUpdate, IngestBatch, IngestResult, NoteIn

log = logging.getLogger("sentinel")

# O que um registro malformado pode causar num parser. Ele é contado e descartado, sem
# levar junto o resto do lote.
BAD_RECORD = (ValueError, TypeError, KeyError, AttributeError)


def same_token(given: str, expected: str) -> bool:
    # Em bytes: com texto, compare_digest falha se vier um caractere fora do ASCII.
    return secrets.compare_digest(given.encode(), expected.encode())


def create_app(settings: Settings | None = None, database: Database | None = None) -> FastAPI:
    settings = settings or default_settings
    database = database or Database(settings.database_url)
    bus = EventBus()
    tickets = TicketStore()
    pipeline = Pipeline(settings, publish=bus.publish)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        database.create_all()
        bus.bind(asyncio.get_running_loop())
        if not settings.requires_analyst_token:
            log.warning("SENTINEL_ANALYST_TOKEN vazio: API de leitura aberta (modo desenvolvimento)")
        if not settings.ingest_token:
            log.warning("SENTINEL_INGEST_TOKEN vazio: ingestão aceita qualquer coletor")
        yield

    app = FastAPI(title="Sentinel SOC", version=__version__, lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware, allow_origins=settings.cors_origins, allow_methods=["*"],
        allow_headers=["Authorization", "Content-Type", "X-Analyst"],
    )

    def get_db():
        yield from database.session()

    Db = Annotated[Session, Depends(get_db)]

    def analyst(authorization: str = Header(default=""),
                x_analyst: str = Header(default="analista")) -> str:
        if settings.requires_analyst_token:
            token = authorization.removeprefix("Bearer ").strip()
            # Token pessoal: o autor é o dono do token, e o nome do cabeçalho é ignorado.
            for name, personal in settings.analysts.items():
                if same_token(token, personal):
                    return name[:128]
            if not (settings.analyst_token and same_token(token, settings.analyst_token)):
                raise HTTPException(401, "token de analista inválido")
        return x_analyst[:128] or "analista"

    def collector(x_sentinel_token: str = Header(default="")) -> None:
        if settings.ingest_token and not same_token(x_sentinel_token, settings.ingest_token):
            raise HTTPException(401, "token de coletor inválido")

    Analyst = Annotated[str, Depends(analyst)]

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "rules": len(pipeline.rules),
                "stream_subscribers": bus.subscribers}

    @app.get("/health/ready")
    def ready(db: Db) -> dict[str, str]:
        """Pode receber tráfego: além do processo, o banco responde."""
        try:
            db.execute(text("SELECT 1"))
        except SQLAlchemyError as exc:
            raise HTTPException(503, "banco de dados indisponível") from exc
        return {"status": "ok"}

    # --- ingestão ---------------------------------------------------------------

    @app.post("/api/v1/ingest", response_model=IngestResult, dependencies=[Depends(collector)])
    def ingest(batch: IngestBatch, db: Db) -> IngestResult:
        parsed, skipped = [], 0
        if batch.format in ("syslog", "nginx"):
            for line in batch.lines:
                try:
                    ev = (parse_syslog_line(line, utc_offset_min=batch.utc_offset_min)
                          if batch.format == "syslog" else parse_nginx_line(line, batch.host))
                except BAD_RECORD:
                    ev = None
                if ev is None:
                    skipped += 1
                    continue
                if batch.host and not ev.host:
                    ev.host = batch.host
                parsed.append(ev)
        else:
            parser = {"windows": parse_windows_event, "wazuh": parse_wazuh_alert,
                      "generic": parse_generic}[batch.format]
            for record in batch.records:
                try:
                    parsed.append(parser(record))
                except BAD_RECORD:
                    skipped += 1
        result = pipeline.ingest(db, parsed, batch.batch_id)
        return IngestResult(skipped=skipped, **result)

    @app.post("/api/v1/ingest/wazuh", response_model=IngestResult,
              dependencies=[Depends(collector)])
    def ingest_wazuh(alert: dict[str, Any], db: Db) -> IngestResult:
        """Recebe um alerta por chamada, como a integração `custom-sentinel` envia."""
        try:
            event = parse_wazuh_alert(alert)
        except BAD_RECORD as exc:
            raise HTTPException(422, "alerta do Wazuh em formato inesperado") from exc
        return IngestResult(**pipeline.ingest(db, [event]))

    @app.get("/api/v1/me")
    def me(who: Analyst) -> dict[str, str]:
        """Nome que assina as ações deste token no histórico dos incidentes."""
        return {"name": who}

    # --- consulta ---------------------------------------------------------------

    @app.get("/api/v1/events")
    def events(db: Db, _: Analyst, q: str = "", user: str = "", ip: str = "", host: str = "",
               action: str = "", limit: int = Query(100, le=1000)) -> list[dict[str, Any]]:
        stmt = select(Event).order_by(Event.ts.desc()).limit(limit)
        if user:
            stmt = stmt.where(Event.user == user)
        if ip:
            stmt = stmt.where(Event.src_ip == ip)
        if host:
            stmt = stmt.where(Event.host == host)
        if action:
            stmt = stmt.where(Event.action == action)
        if q:
            stmt = stmt.where(Event.message.ilike(f"%{q}%"))
        return [_event_dict(e) for e in db.scalars(stmt)]

    @app.get("/api/v1/alerts")
    def alerts(db: Db, _: Analyst, severity: str = "", rule_id: str = "", q: str = "",
               limit: int = Query(100, le=500)) -> list[dict[str, Any]]:
        stmt = select(Alert).order_by(Alert.ts.desc(), Alert.id.desc()).limit(limit)
        if severity:
            stmt = stmt.where(Alert.severity == severity)
        if rule_id:
            stmt = stmt.where(Alert.rule_id == rule_id)
        if q:
            like = f"%{q}%"
            stmt = stmt.where(or_(Alert.title.ilike(like), Alert.src_ip.ilike(like),
                                  Alert.user.ilike(like), Alert.host.ilike(like)))
        return [alert_to_dict(a) for a in db.scalars(stmt)]

    @app.get("/api/v1/alerts/{alert_id}")
    def alert_detail(alert_id: int, db: Db, _: Analyst) -> dict[str, Any]:
        alert = db.get(Alert, alert_id)
        if alert is None:
            raise HTTPException(404, "alerta não encontrado")
        evs = db.scalars(select(Event).where(Event.id.in_(alert.event_ids or [])).order_by(Event.ts)).all()
        return {**alert_to_dict(alert), "events": [_event_dict(e) for e in evs]}

    @app.get("/api/v1/incidents")
    def incidents(db: Db, _: Analyst, status: str = "", severity: str = "",
                  open_only: bool = False, limit: int = Query(100, le=500)) -> list[dict[str, Any]]:
        stmt = select(Incident).options(selectinload(Incident.alerts)).order_by(
            Incident.updated_at.desc()).limit(limit)
        if status:
            stmt = stmt.where(Incident.status == status)
        if open_only:
            stmt = stmt.where(Incident.status.in_(OPEN_STATUSES))
        if severity:
            stmt = stmt.where(Incident.severity == severity)
        return [_incident_dict(i) for i in db.scalars(stmt)]

    def _load_incident(db: Session, incident_id: int) -> Incident:
        incident = db.scalars(
            select(Incident).where(Incident.id == incident_id)
            .options(selectinload(Incident.alerts), selectinload(Incident.notes))
            # A sessão mantém o incidente carregado antes do commit; sem isso as
            # anotações recém-gravadas não aparecem na resposta.
            .execution_options(populate_existing=True)
        ).first()
        if incident is None:
            raise HTTPException(404, "incidente não encontrado")
        return incident

    @app.get("/api/v1/incidents/{incident_id}")
    def incident_detail(incident_id: int, db: Db, _: Analyst) -> dict[str, Any]:
        incident = _load_incident(db, incident_id)
        return {
            **_incident_dict(incident),
            "alerts": [alert_to_dict(a) for a in sorted(incident.alerts, key=lambda a: a.ts)],
            "notes": [_note_dict(n) for n in incident.notes],
        }

    @app.patch("/api/v1/incidents/{incident_id}")
    def incident_update(incident_id: int, body: IncidentUpdate, db: Db, who: Analyst) -> dict[str, Any]:
        incident = _load_incident(db, incident_id)
        if body.assignee is not None and body.assignee != incident.assignee:
            db.add(IncidentNote(incident_id=incident.id, author=who, kind="assignment",
                                text=f"Responsável: {body.assignee or 'ninguém'}"))
            incident.assignee = body.assignee
            incident.updated_at = utcnow()
        if body.status:
            try:
                change_status(db, incident, body.status, who, body.resolution)
            except TransitionError as exc:
                raise HTTPException(422, str(exc)) from exc
        db.commit()
        bus.publish("incident", {"id": incident.id, "status": incident.status})
        return incident_detail(incident_id, db, who)

    @app.post("/api/v1/incidents/{incident_id}/notes", status_code=201)
    def add_note(incident_id: int, body: NoteIn, db: Db, who: Analyst) -> dict[str, Any]:
        incident = _load_incident(db, incident_id)
        note = IncidentNote(incident_id=incident.id, author=who, kind="note", text=body.text)
        db.add(note)
        incident.updated_at = utcnow()
        db.commit()
        return _note_dict(note)

    @app.get("/api/v1/incidents/{incident_id}/report", response_class=PlainTextResponse)
    def report(incident_id: int, db: Db, _: Analyst) -> str:
        incident = _load_incident(db, incident_id)
        ids = {eid for a in incident.alerts for eid in (a.event_ids or [])}
        evs = db.scalars(select(Event).where(Event.id.in_(ids)).order_by(Event.ts)).all() if ids else []
        return incident_report(incident, evs)

    @app.get("/api/v1/rules")
    def rules(_: Analyst) -> list[dict[str, Any]]:
        builtin = [
            ("COR-001", "Força bruta por IP", "high", ["T1110.001"]),
            ("COR-002", "Password spraying", "high", ["T1110.003"]),
            ("COR-003", "Login após força bruta", "critical", ["T1110", "T1078"]),
            ("COR-004", "Viagem impossível", "high", ["T1078"]),
            ("COR-005", "Acesso fora do horário", "low", ["T1078"]),
            ("ANM-001", "Primeiro acesso do usuário a partir do IP", "medium", ["T1078"]),
            ("ANM-002", "Volume anormal de eventos no host", "medium", []),
        ]
        out = [{"id": r.id, "title": r.title, "severity": r.severity, "mitre": r.mitre,
                "tactic": r.tactic, "kind": "assinatura"} for r in pipeline.rules]
        out += [{"id": i, "title": t, "severity": s, "mitre": m, "tactic": "",
                 "kind": "correlação" if i.startswith("COR") else "anomalia"}
                for i, t, s, m in builtin]
        return out

    @app.get("/api/v1/stats/overview")
    def overview(db: Db, _: Analyst, hours: int = Query(24, ge=1, le=168)) -> dict[str, Any]:
        now = utcnow()
        since = now - timedelta(hours=hours)
        events_count = db.scalar(select(func.count()).select_from(Event).where(Event.ts >= since)) or 0
        recent = db.scalars(select(Alert).where(Alert.ts >= since)).all()

        per_hour = Counter()
        for a in recent:
            per_hour[int((now - a.ts).total_seconds() // 3600)] += 1
        timeline = [{"hours_ago": h, "count": per_hour.get(h, 0)} for h in range(hours - 1, -1, -1)]

        open_incidents = db.scalars(select(Incident).where(Incident.status.in_(OPEN_STATUSES))).all()
        closed = db.scalars(select(Incident).where(
            Incident.closed_at.is_not(None), Incident.closed_at >= now - timedelta(days=30))).all()
        mttr = (sum((i.closed_at - i.created_at).total_seconds() for i in closed) / len(closed) / 60
                if closed else None)

        mitre = Counter(t for a in recent for t in (a.mitre or []))
        return {
            "window_hours": hours,
            "events": events_count,
            "alerts": len(recent),
            "alerts_by_severity": dict(Counter(a.severity for a in recent)),
            "open_incidents": len(open_incidents),
            "open_by_severity": dict(Counter(i.severity for i in open_incidents)),
            "mttr_minutes": round(mttr, 1) if mttr is not None else None,
            "timeline": timeline,
            "top_sources": Counter(a.src_ip for a in recent if a.src_ip).most_common(8),
            "top_rules": Counter(f"{a.rule_id} · {a.title.split(':')[0]}" for a in recent).most_common(8),
            "mitre": mitre.most_common(),
            "risky_entities": _risk_ranking(recent, now),
        }

    # --- tempo real -------------------------------------------------------------

    @app.post("/api/v1/stream/ticket")
    def stream_ticket(_: Analyst) -> dict[str, str]:
        return {"ticket": tickets.issue()}

    @app.get("/api/v1/stream")
    async def stream(request: Request, ticket: str = "") -> StreamingResponse:
        if settings.requires_analyst_token and not tickets.redeem(ticket):
            raise HTTPException(401, "ticket inválido ou expirado")
        queue = bus.subscribe()

        async def gen():
            try:
                yield "retry: 3000\n\n"
                while not await request.is_disconnected():
                    try:
                        yield await asyncio.wait_for(queue.get(), timeout=15)
                    except TimeoutError:
                        yield ": ping\n\n"
            finally:
                bus.unsubscribe(queue)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    return app


def _event_dict(e: Event) -> dict[str, Any]:
    return {"id": e.id, "ts": e.ts.isoformat() + "Z", "source": e.source, "host": e.host,
            "category": e.category, "action": e.action, "outcome": e.outcome, "user": e.user,
            "src_ip": e.src_ip, "process": e.process, "message": e.message, "extra": e.extra}


def _incident_dict(i: Incident) -> dict[str, Any]:
    return {"id": i.id, "title": i.title, "status": i.status, "severity": i.severity,
            "assignee": i.assignee, "entities": i.entities, "mitre": i.mitre, "tactics": i.tactics,
            "resolution": i.resolution, "alert_count": len(i.alerts),
            "created_at": i.created_at.isoformat() + "Z", "updated_at": i.updated_at.isoformat() + "Z",
            "closed_at": i.closed_at.isoformat() + "Z" if i.closed_at else None}


def _note_dict(n: IncidentNote) -> dict[str, Any]:
    return {"id": n.id, "ts": n.ts.isoformat() + "Z", "author": n.author, "kind": n.kind, "text": n.text}


def _risk_ranking(alerts: list[Alert], now, half_life_h: float = 6.0) -> list[dict[str, Any]]:
    """Risco por entidade: soma das pontuações com meia-vida de 6 h.

    Um alerta antigo pesa menos que um recente, então a lista mostra quem está
    sob ataque agora, não quem teve muitos alertas ontem.
    """
    scores: Counter = Counter()
    for a in alerts:
        age_h = max(0.0, (now - a.ts).total_seconds() / 3600)
        weight = a.score * 0.5 ** (age_h / half_life_h)
        for kind, value in (("ip", a.src_ip), ("user", a.user), ("host", a.host)):
            if value:
                scores[(kind, value)] += weight
    return [{"kind": k, "value": v, "score": round(s, 1)} for (k, v), s in scores.most_common(10)]


app = create_app()

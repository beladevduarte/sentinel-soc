"""Grava as respostas da API para a demonstração online do painel.

Sobe a aplicação em memória, injeta o ataque do simulador e guarda o que a API
responde. Nada é escrito à mão: alerta, incidente e relatório saem do motor.

    cd backend && python -m tools.gravar_demo ../frontend/src/demo-data/snapshot.json
"""

import asyncio
import json
import random
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "simulator"))

import simulate  # noqa: E402

from sentinel.config import Settings  # noqa: E402
from sentinel.db import Database  # noqa: E402
from sentinel.main import create_app  # noqa: E402
from sentinel.models import utcnow  # noqa: E402


class Lotes:
    """Recebe os lotes do simulador no lugar do cliente HTTP."""

    def __init__(self):
        self.itens: list[dict] = []

    def send(self, fmt, *, lines=None, records=None, host=""):
        self.itens.append({"format": fmt, "host": host, "lines": lines or [], "records": records or []})


async def gravar(destino: Path) -> dict:
    random.seed(7)
    settings = Settings(database_url="sqlite://", ingest_token="", analyst_token="",
                        business_hours_start=0, business_hours_end=24, weekend_alerts=False)
    database = Database(settings.database_url)
    database.create_all()
    app = create_app(settings, database)
    agora = utcnow()
    lotes = Lotes()
    simulate.baseline(lotes, agora)
    simulate.attack(lotes, agora, 0)

    transporte = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transporte, base_url="http://demo/api/v1",
                                 headers={"X-Analyst": "analista"}) as c:
        async def get(path, **params):
            r = await c.get(path, params=params)
            r.raise_for_status()
            return r

        for lote in lotes.itens:
            (await c.post("/ingest", json=lote)).raise_for_status()

        incidentes = (await get("/incidents")).json()
        dados = {
            "recordedAt": agora.isoformat() + "Z",
            "overview": (await get("/stats/overview")).json(),
            "rules": (await get("/rules")).json(),
            "events": (await get("/events", limit=1000)).json(),
            "incidents": incidentes,
            "alerts": {}, "incidentDetail": {}, "reports": {},
        }
        for a in (await get("/alerts", limit=500)).json():
            dados["alerts"][a["id"]] = (await get(f"/alerts/{a['id']}")).json()
        for i in incidentes:
            dados["incidentDetail"][i["id"]] = (await get(f"/incidents/{i['id']}")).json()
            dados["reports"][i["id"]] = (await get(f"/incidents/{i['id']}/report")).text

    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(json.dumps(dados, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"{len(dados['events'])} eventos, {len(dados['alerts'])} alertas, {len(incidentes)} incidentes")
    return dados


if __name__ == "__main__":
    asyncio.run(gravar(Path(sys.argv[1])))

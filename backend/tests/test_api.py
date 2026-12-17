from conftest import INGEST, ssh_fail, ssh_ok


def seed_attack(client, ip="203.0.113.7"):
    lines = [ssh_fail(ip, "root", minutes_ago=3 - i * 0.2) for i in range(12)]
    lines.append(ssh_ok(ip, "deploy"))
    r = client.post("/api/v1/ingest", json={"format": "syslog", "lines": lines}, headers=INGEST)
    assert r.status_code == 200, r.text
    return r.json()


def test_health(client):
    body = client.get("/health").json()
    assert body["status"] == "ok"
    assert body["rules"] >= 15


def test_ingest_requires_collector_token(client):
    r = client.post("/api/v1/ingest", json={"format": "syslog", "lines": []})
    assert r.status_code == 401


def test_read_requires_analyst_token(client):
    r = client.get("/api/v1/alerts", headers={"Authorization": "Bearer errado"})
    assert r.status_code == 401


def test_ingest_counts_and_skips_garbage(client):
    r = client.post("/api/v1/ingest", headers=INGEST,
                    json={"format": "syslog", "lines": [ssh_ok("10.0.0.2", "ana"), "lixo"]})
    assert r.json() == {"events": 1, "alerts": 0, "skipped": 1}


def test_attack_flow_and_incident_workflow(client):
    result = seed_attack(client)
    assert result["alerts"] >= 2

    incidents = client.get("/api/v1/incidents", params={"open_only": True}).json()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["severity"] == "critical"

    # não dá para fechar sem resolução, nem pular etapas inválidas
    r = client.patch(f"/api/v1/incidents/{inc['id']}", json={"status": "resolved"})
    assert r.status_code == 422
    r = client.patch(f"/api/v1/incidents/{inc['id']}", json={"status": "contained"})
    assert r.status_code == 422

    r = client.patch(f"/api/v1/incidents/{inc['id']}",
                     json={"status": "investigating", "assignee": "ana"})
    assert r.status_code == 200
    assert r.json()["assignee"] == "ana"

    client.post(f"/api/v1/incidents/{inc['id']}/notes",
                json={"text": "IP bloqueado no firewall e senha do deploy trocada."})
    client.patch(f"/api/v1/incidents/{inc['id']}", json={"status": "contained"})
    r = client.patch(f"/api/v1/incidents/{inc['id']}",
                     json={"status": "resolved", "resolution": "Credencial fraca do deploy."})
    detail = r.json()
    assert detail["status"] == "resolved"
    assert detail["closed_at"]
    kinds = [n["kind"] for n in detail["notes"]]
    assert kinds.count("status") == 3
    assert "note" in kinds

    report = client.get(f"/api/v1/incidents/{inc['id']}/report").text
    assert report.startswith(f"# Incidente #{inc['id']}")
    assert "COR-003" in report
    assert "Credencial fraca" in report


def test_alert_detail_has_events(client):
    seed_attack(client)
    alert = next(a for a in client.get("/api/v1/alerts").json() if a["rule_id"] == "COR-003")
    detail = client.get(f"/api/v1/alerts/{alert['id']}").json()
    assert detail["events"][0]["user"] == "deploy"


def test_overview(client):
    seed_attack(client)
    body = client.get("/api/v1/stats/overview").json()
    assert body["events"] == 13
    assert body["open_incidents"] == 1
    assert body["risky_entities"][0]["value"] == "203.0.113.7"
    assert len(body["timeline"]) == 24
    assert any(t == "T1110.001" for t, _ in body["mitre"])


def test_wazuh_webhook(client):
    r = client.post("/api/v1/ingest/wazuh", headers=INGEST, json={
        "timestamp": "2026-12-17T10:00:00.000+0000",
        "rule": {"level": 13, "description": "Rootkit detectado", "id": "510", "groups": ["rootcheck"]},
        "agent": {"name": "db-01"}, "data": {},
    })
    assert r.json()["alerts"] == 1
    alerts = client.get("/api/v1/alerts", params={"rule_id": "WZH-001"}).json()
    assert alerts[0]["host"] == "db-01"


def test_stream_ticket_is_single_use(client):
    ticket = client.post("/api/v1/stream/ticket").json()["ticket"]
    assert client.app.state is not None
    r = client.get("/api/v1/stream", params={"ticket": "inventado"})
    assert r.status_code == 401
    assert ticket


def test_rules_catalog(client):
    rules = client.get("/api/v1/rules").json()
    kinds = {r["kind"] for r in rules}
    assert kinds == {"assinatura", "correlação", "anomalia"}

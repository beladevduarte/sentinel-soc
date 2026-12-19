from sentinel.incidents import attach_to_incident
from sentinel.models import Alert, utcnow


def add(session, title: str, severity: str, tactic: str):
    alert = Alert(ts=utcnow(), rule_id="T-1", title=title, severity=severity, tactic=tactic,
                  src_ip="203.0.113.9", mitre=[], score=50, dedup_key=title)
    session.add(alert)
    session.flush()
    return attach_to_incident(session, alert, 2)[0]


def test_worst_alert_names_the_incident_even_after_escalation(session):
    add(session, "Scanner identificado", "medium", "reconnaissance")
    add(session, "SQL injection", "high", "initial-access")
    incident = add(session, "Força bruta", "high", "credential-access")
    assert (incident.severity, incident.title) == ("critical", "SQL injection")  # subiu por três táticas

    incident = add(session, "Login após força bruta", "critical", "initial-access")
    assert incident.title == "Login após força bruta"
    assert add(session, "Conta criada", "medium", "persistence").title == "Login após força bruta"

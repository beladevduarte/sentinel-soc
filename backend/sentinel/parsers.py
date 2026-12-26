"""Parsers de log para um formato único de evento.

Cada fonte (sshd, sudo, useradd, Windows Security, nginx, alerta do Wazuh)
vira um `NormalizedEvent` com os mesmos campos. As regras de detecção só
conhecem esse formato, então uma fonte nova não exige regra nova.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sentinel.models import Event, utcnow

# Tamanho de cada coluna de texto da tabela de eventos.
LIMITS = {c.name: c.type.length for c in Event.__table__.columns if getattr(c.type, "length", None)}


@dataclass
class NormalizedEvent:
    ts: datetime
    source: str
    category: str
    action: str
    outcome: str = "unknown"
    host: str = ""
    user: str = ""
    src_ip: str = ""
    process: str = ""
    message: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # O conteúdo do log é escolhido por quem ataca. O PostgreSQL recusa texto maior que
        # a coluna e o byte nulo, e um evento recusado derrubaria o lote inteiro.
        cut = []
        for name in (*LIMITS, "message"):
            value = getattr(self, name).replace("\x00", "")
            limit = LIMITS.get(name)
            if limit and len(value) > limit:
                value = value[:limit]
                cut.append(name)
            setattr(self, name, value)
        if cut:
            self.extra = {**self.extra, "truncated": cut}

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

# "Dec 17 10:01:02 web-01 sshd[811]: mensagem"
BSD_SYSLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s"
    r"(?P<host>\S+)\s(?P<prog>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$"
)
# "2026-12-17T10:01:02.123+00:00 web-01 sshd[811]: mensagem" (rsyslog/journald)
ISO_SYSLOG = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s"
    r"(?P<host>\S+)\s(?P<prog>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$"
)

SSH_FAILED = re.compile(
    r"Failed (?P<method>password|publickey|keyboard-interactive/pam) for "
    r"(?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"
)
SSH_ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
    r"from (?P<ip>[\d.:a-fA-F]+)"
)
SSH_INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+)")
SUDO = re.compile(
    r"^\s*(?P<user>\S+) : (?:(?P<fail>.*?) ; )?TTY=\S+ ; PWD=\S+ ; USER=(?P<target>\S+) ; "
    r"COMMAND=(?P<cmd>.+)$"
)
USERADD = re.compile(r"new user: name=(?P<user>[^,]+)")
GROUP_ADD = re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")

PRIVILEGED_GROUPS = {"sudo", "wheel", "admin", "root", "docker", "administrators"}

NGINX = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+) '
    r'(?P<proto>[^"]+)" (?P<status>\d{3}) (?P<size>\d+|-) "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"'
)


def to_utc_naive(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt
    return dt.astimezone(UTC).replace(tzinfo=None)


def _bsd_ts(mon: str, day: str, time: str, now: datetime | None = None,
            utc_offset_min: int = 0) -> datetime:
    # O syslog BSD não traz ano nem fuso: a hora é a do relógio do servidor. Se a data
    # cair no futuro, é do ano anterior (log de 31/12 lido em 01/01).
    offset = timedelta(minutes=utc_offset_min)
    local_now = (now or utcnow()) + offset
    hh, mm, ss = (int(p) for p in time.split(":"))
    for year in (local_now.year, local_now.year - 1):
        try:
            ts = datetime(year, MONTHS[mon], int(day), hh, mm, ss)
        except ValueError:
            continue  # 29/02 fora de ano bissexto
        if (ts - local_now).days <= 1:
            return ts - offset
    raise ValueError(f"data inválida no syslog: {mon} {day} {time}")


def parse_syslog_line(line: str, now: datetime | None = None,
                      utc_offset_min: int = 0) -> NormalizedEvent | None:
    line = line.rstrip("\n")
    match = BSD_SYSLOG.match(line)
    if match:
        ts = _bsd_ts(match["mon"], match["day"], match["time"], now, utc_offset_min)
    else:
        match = ISO_SYSLOG.match(line)
        if not match:
            return None
        ts = to_utc_naive(datetime.fromisoformat(match["iso"].replace("Z", "+00:00")))

    host, prog, msg = match["host"], match["prog"], match["msg"]
    base = {"ts": ts, "source": prog, "host": host, "process": prog, "message": msg}

    if prog == "sshd":
        return _parse_sshd(msg, base)
    if prog == "sudo":
        return _parse_sudo(msg, base)
    if prog in ("useradd", "adduser"):
        found = USERADD.search(msg)
        if found:
            return NormalizedEvent(**base, category="iam", action="user_created",
                                   outcome="success", user=found["user"].strip())
    if prog in ("usermod", "gpasswd"):
        found = GROUP_ADD.search(msg)
        if found:
            group = found["group"]
            return NormalizedEvent(
                **base, category="iam", action="group_member_added", outcome="success",
                user=found["user"],
                extra={"group": group, "privileged": group.lower() in PRIVILEGED_GROUPS},
            )
    return NormalizedEvent(**base, category="system", action="log")


def _parse_sshd(msg: str, base: dict) -> NormalizedEvent:
    if found := SSH_ACCEPTED.search(msg):
        return NormalizedEvent(**base, category="authentication", action="login_success",
                               outcome="success", user=found["user"], src_ip=found["ip"],
                               extra={"method": found["method"], "service": "ssh"})
    if found := SSH_FAILED.search(msg):
        return NormalizedEvent(**base, category="authentication", action="login_failed",
                               outcome="failure", user=found["user"], src_ip=found["ip"],
                               extra={"method": found["method"], "service": "ssh",
                                      "invalid_user": bool(found["invalid"])})
    if found := SSH_INVALID.search(msg):
        return NormalizedEvent(**base, category="authentication", action="login_failed",
                               outcome="failure", user=found["user"], src_ip=found["ip"],
                               extra={"service": "ssh", "invalid_user": True})
    return NormalizedEvent(**base, category="authentication", action="log")


def _parse_sudo(msg: str, base: dict) -> NormalizedEvent:
    found = SUDO.match(msg)
    if not found:
        return NormalizedEvent(**base, category="process", action="log")
    failed = bool(found["fail"])
    return NormalizedEvent(
        **base, category="process", action="sudo_denied" if failed else "sudo",
        outcome="failure" if failed else "success", user=found["user"],
        extra={"target_user": found["target"], "command": found["cmd"].strip()},
    )


# IDs do log de segurança do Windows que viram ação conhecida.
WINDOWS_ACTIONS: dict[int, tuple[str, str, str]] = {
    4624: ("authentication", "login_success", "success"),
    4625: ("authentication", "login_failed", "failure"),
    4648: ("authentication", "explicit_credentials", "success"),
    4672: ("authentication", "special_privileges", "success"),
    4688: ("process", "process_created", "success"),
    4720: ("iam", "user_created", "success"),
    4726: ("iam", "user_deleted", "success"),
    4728: ("iam", "group_member_added", "success"),
    4732: ("iam", "group_member_added", "success"),
    4756: ("iam", "group_member_added", "success"),
    1102: ("system", "audit_log_cleared", "success"),
    4698: ("persistence", "scheduled_task_created", "success"),
    7045: ("persistence", "service_installed", "success"),
}


def parse_windows_event(data: dict[str, Any]) -> NormalizedEvent:
    """Evento do Windows já em JSON (Winlogbeat, NXLog ou o próprio agente)."""
    event_id = int(data.get("EventID") or data.get("event_id") or 0)
    category, action, outcome = WINDOWS_ACTIONS.get(event_id, ("system", "log", "unknown"))
    raw_ts = data.get("TimeCreated") or data.get("@timestamp") or data.get("ts")
    ts = to_utc_naive(datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))) if raw_ts else utcnow()
    ip = str(data.get("IpAddress") or "")
    if ip == "-":
        ip = ""
    group = str(data.get("TargetGroupName") or data.get("GroupName") or "")
    extra: dict[str, Any] = {"event_id": event_id}
    if group:
        extra["group"] = group
        extra["privileged"] = group.lower() in PRIVILEGED_GROUPS or "admin" in group.lower()
    if data.get("LogonType") is not None:
        extra["logon_type"] = int(data["LogonType"])
    if data.get("CommandLine"):
        extra["command"] = data["CommandLine"]
    user = str(data.get("TargetUserName") or data.get("SubjectUserName") or "")
    if action == "group_member_added" and data.get("MemberName"):
        user = str(data["MemberName"])
    return NormalizedEvent(
        ts=ts, source="windows", host=str(data.get("Computer") or data.get("host") or ""),
        category=category, action=action, outcome=outcome, user=user, src_ip=ip,
        process=str(data.get("NewProcessName") or data.get("ProcessName") or ""),
        message=str(data.get("Message") or f"EventID {event_id}"), extra=extra,
    )


def parse_nginx_line(line: str, host: str = "") -> NormalizedEvent | None:
    match = NGINX.match(line.strip())
    if not match:
        return None
    ts = to_utc_naive(datetime.strptime(match["ts"], "%d/%b/%Y:%H:%M:%S %z"))
    status = int(match["status"])
    return NormalizedEvent(
        ts=ts, source="nginx", host=host, category="web", action="http_request",
        outcome="failure" if status >= 400 else "success",
        user="" if match["user"] == "-" else match["user"], src_ip=match["ip"],
        message=f'{match["method"]} {match["path"]} {status}',
        extra={"method": match["method"], "path": match["path"], "status": status,
               "user_agent": match["ua"], "referer": match["ref"]},
    )


def parse_wazuh_alert(alert: dict[str, Any]) -> NormalizedEvent:
    """Alerta do Wazuh (alerts.json), recebido pela integração `custom-sentinel`."""
    rule = alert.get("rule", {})
    data = alert.get("data", {})
    agent = alert.get("agent", {})
    groups = [g.lower() for g in rule.get("groups", [])]
    raw_ts = alert.get("timestamp")
    ts = to_utc_naive(datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))) if raw_ts else utcnow()
    if "authentication_failed" in groups or "authentication_failures" in groups:
        category, action, outcome = "authentication", "login_failed", "failure"
    elif "authentication_success" in groups:
        category, action, outcome = "authentication", "login_success", "success"
    else:
        category, action, outcome = "wazuh", "wazuh_alert", "unknown"
    mitre = rule.get("mitre", {})
    return NormalizedEvent(
        ts=ts, source="wazuh", host=str(agent.get("name", "")), category=category,
        action=action, outcome=outcome,
        user=str(data.get("dstuser") or data.get("srcuser") or ""),
        src_ip=str(data.get("srcip", "")), message=str(rule.get("description", "")),
        extra={"wazuh_rule": rule.get("id"), "wazuh_level": int(rule.get("level", 0)),
               "mitre": mitre.get("id", []), "groups": groups,
               "full_log": alert.get("full_log", "")},
    )


def parse_generic(data: dict[str, Any]) -> NormalizedEvent:
    """Evento já normalizado por quem enviou (agente próprio, scripts)."""
    raw_ts = data.get("ts")
    ts = to_utc_naive(datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))) if raw_ts else utcnow()
    known = {"ts", "source", "category", "action", "outcome", "host", "user", "src_ip",
             "process", "message"}
    return NormalizedEvent(
        ts=ts, source=str(data.get("source", "custom")), category=str(data.get("category", "custom")),
        action=str(data.get("action", "log")), outcome=str(data.get("outcome", "unknown")),
        host=str(data.get("host", "")), user=str(data.get("user", "")),
        src_ip=str(data.get("src_ip", "")), process=str(data.get("process", "")),
        message=str(data.get("message", "")),
        extra={k: v for k, v in data.items() if k not in known},
    )

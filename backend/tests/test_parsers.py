from datetime import datetime

from sentinel.parsers import (
    parse_nginx_line, parse_syslog_line, parse_wazuh_alert, parse_windows_event,
)

NOW = datetime(2026, 12, 17, 12, 0, 0)


def test_ssh_failed_invalid_user():
    ev = parse_syslog_line(
        "Dec 17 10:01:02 web-01 sshd[811]: Failed password for invalid user oracle "
        "from 203.0.113.7 port 52114 ssh2", now=NOW)
    assert ev.action == "login_failed"
    assert ev.user == "oracle"
    assert ev.src_ip == "203.0.113.7"
    assert ev.extra["invalid_user"] is True
    assert ev.ts == datetime(2026, 12, 17, 10, 1, 2)
    assert ev.host == "web-01"


def test_ssh_accepted_publickey_iso():
    ev = parse_syslog_line(
        "2026-12-17T13:01:02-03:00 bastion sshd[90]: Accepted publickey for ana "
        "from 198.51.100.20 port 4000 ssh2: ED25519 SHA256:abc")
    assert ev.action == "login_success"
    assert ev.ts == datetime(2026, 12, 17, 16, 1, 2)  # convertido para UTC
    assert ev.extra["method"] == "publickey"


def test_bsd_timestamp_from_last_year():
    ev = parse_syslog_line("Dec 31 23:59:00 web-01 sshd[1]: Invalid user x from 192.0.2.1",
                           now=datetime(2027, 1, 1, 0, 5))
    assert ev.ts.year == 2026
    assert ev.action == "login_failed"


def test_sudo_and_denied():
    ok = parse_syslog_line("Dec 17 10:00:00 web-01 sudo:      ana : TTY=pts/0 ; PWD=/home/ana ; "
                           "USER=root ; COMMAND=/bin/bash", now=NOW)
    assert ok.action == "sudo"
    assert ok.extra["command"] == "/bin/bash"
    denied = parse_syslog_line("Dec 17 10:00:00 web-01 sudo:     joao : user NOT in sudoers ; "
                               "TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/cat /etc/shadow",
                               now=NOW)
    assert denied.action == "sudo_denied"
    assert denied.outcome == "failure"


def test_useradd_and_privileged_group():
    created = parse_syslog_line("Dec 17 10:00:00 web-01 useradd[22]: new user: name=suporte, "
                                "UID=1001, GID=1001, home=/home/suporte", now=NOW)
    assert created.action == "user_created"
    assert created.user == "suporte"
    group = parse_syslog_line("Dec 17 10:00:01 web-01 usermod[23]: add 'suporte' to group 'sudo'",
                              now=NOW)
    assert group.action == "group_member_added"
    assert group.extra["privileged"] is True


def test_unknown_line_is_kept_as_log():
    ev = parse_syslog_line("Dec 17 10:00:00 web-01 cron[5]: (root) CMD (run-parts)", now=NOW)
    assert ev.action == "log"
    assert parse_syslog_line("isso não é syslog") is None


def test_windows_failed_logon():
    ev = parse_windows_event({"EventID": 4625, "TimeCreated": "2026-12-17T10:00:00Z",
                              "Computer": "DC01", "TargetUserName": "administrator",
                              "IpAddress": "203.0.113.9", "LogonType": 3})
    assert ev.action == "login_failed"
    assert ev.extra["logon_type"] == 3
    assert ev.src_ip == "203.0.113.9"


def test_windows_admin_group():
    ev = parse_windows_event({"EventID": 4732, "TimeCreated": "2026-12-17T10:00:00Z",
                              "Computer": "DC01", "MemberName": "CN=temp",
                              "TargetGroupName": "Administrators"})
    assert ev.action == "group_member_added"
    assert ev.extra["privileged"] is True
    assert ev.user == "CN=temp"


def test_nginx():
    ev = parse_nginx_line('203.0.113.50 - - [17/Dec/2026:10:00:00 +0000] "GET /index.php?id=1%20'
                          'UNION%20SELECT%201 HTTP/1.1" 500 120 "-" "sqlmap/1.8"', host="web-01")
    assert ev.action == "http_request"
    assert ev.extra["status"] == 500
    assert ev.extra["user_agent"].startswith("sqlmap")
    assert ev.outcome == "failure"


def test_wazuh_alert():
    ev = parse_wazuh_alert({
        "timestamp": "2026-12-17T10:00:00.000+0000",
        "rule": {"level": 10, "description": "sshd: brute force", "id": "5712",
                 "groups": ["syslog", "sshd", "authentication_failures"],
                 "mitre": {"id": ["T1110"]}},
        "agent": {"name": "web-02"}, "data": {"srcip": "203.0.113.3", "dstuser": "root"},
    })
    assert ev.source == "wazuh"
    assert ev.action == "login_failed"
    assert ev.extra["mitre"] == ["T1110"]
    assert ev.host == "web-02"


def test_bsd_time_uses_the_server_offset():
    ev = parse_syslog_line("Dec 17 09:00:00 web-01 sshd[1]: Invalid user x from 192.0.2.1",
                           now=NOW, utc_offset_min=-180)
    assert ev.ts == datetime(2026, 12, 17, 12, 0)  # 9h em São Paulo


def test_bsd_new_year_is_decided_by_the_server_clock():
    ev = parse_syslog_line("Dec 31 22:00:00 web-01 sshd[1]: Invalid user x from 192.0.2.1",
                           now=datetime(2027, 1, 1, 1, 5), utc_offset_min=-180)
    assert ev.ts == datetime(2027, 1, 1, 1, 0)


def test_leap_day_read_in_the_following_year():
    ev = parse_syslog_line("Feb 29 10:00:00 web-01 cron[5]: x", now=datetime(2029, 1, 10))
    assert ev.ts == datetime(2028, 2, 29, 10, 0)


def test_oversized_fields_are_cut_and_flagged():
    ev = parse_nginx_line(f'203.0.113.50 - {"a" * 300} [17/Dec/2026:10:00:00 +0000] '
                          '"GET / HTTP/1.1" 200 1 "-" "-"')
    assert len(ev.user) == 128
    assert ev.extra["truncated"] == ["user"]

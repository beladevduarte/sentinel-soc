import importlib.util
import json
import sys
from pathlib import Path

import pytest

AGENT = Path(__file__).resolve().parents[2] / "agent" / "sentinel_agent.py"


@pytest.fixture(scope="module")
def agent():
    spec = importlib.util.spec_from_file_location("sentinel_agent", AGENT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["sentinel_agent"] = module  # o dataclass procura o módulo aqui
    spec.loader.exec_module(module)
    return module


def test_failed_batch_is_resent_unchanged(agent, tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("a\nb\n")
    w = agent.Watched(str(log), "syslog")
    sent = []

    def deliver(ok):
        def run(item):
            sent.append((item.batch_id, list(item.pending)))
            return ok
        return run

    agent.collect(w, "web-01", 500, deliver(False))
    with log.open("a") as fh:
        fh.write("c\n")
    assert w.confirmed == (0, 0)
    agent.collect(w, "web-01", 500, deliver(True))
    agent.collect(w, "web-01", 500, deliver(True))

    assert sent[0] == sent[1]
    assert [lines for _, lines in sent] == [["a", "b"], ["a", "b"], ["c"]]
    assert sent[2][0] != sent[0][0]


def test_state_only_advances_after_confirmation(agent, tmp_path):
    log, state = tmp_path / "auth.log", tmp_path / "state.json"
    log.write_text("a\n")
    w = agent.Watched(str(log), "syslog")
    agent.collect(w, "web-01", 500, lambda _: False)
    agent.save_state(str(state), [w])
    assert json.loads(state.read_text())[str(log)]["offset"] == 0
    agent.collect(w, "web-01", 500, lambda _: True)
    agent.save_state(str(state), [w])
    assert json.loads(state.read_text())[str(log)]["offset"] == log.stat().st_size


def test_incomplete_line_waits(agent, tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("completa\nparcial")
    assert agent.read_new_lines(agent.Watched(str(log), "syslog"), 500) == ["completa"]

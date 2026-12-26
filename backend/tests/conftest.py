import os
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from sentinel.config import Settings
from sentinel.db import Base, Database
from sentinel.main import create_app
from sentinel.models import utcnow
from sentinel.pipeline import Pipeline


def make_settings(**overrides) -> Settings:
    base = dict(
        database_url="sqlite://", ingest_token="coletor-teste", analyst_token="analista-teste",
        business_hours_start=0, business_hours_end=24, weekend_alerts=False,
    )
    base.update(overrides)
    return Settings(**base)


@pytest.fixture
def settings() -> Settings:
    return make_settings()


@pytest.fixture
def database(settings):
    # O SQLite não confere o tamanho das colunas. No CI a mesma suíte roda também no
    # PostgreSQL, com SENTINEL_TEST_DATABASE_URL apontando para um banco descartável.
    db = Database(os.getenv("SENTINEL_TEST_DATABASE_URL") or settings.database_url)
    db.create_all()
    yield db
    Base.metadata.drop_all(db.engine)
    db.engine.dispose()


@pytest.fixture
def session(database):
    with database.SessionLocal() as s:
        yield s


@pytest.fixture
def pipeline(settings) -> Pipeline:
    return Pipeline(settings)


@pytest.fixture
def client(settings, database):
    app = create_app(settings, database)
    with TestClient(app) as c:
        c.headers.update({"Authorization": "Bearer analista-teste", "X-Analyst": "ana"})
        yield c


INGEST = {"X-Sentinel-Token": "coletor-teste"}


def iso(minutes_ago: float = 0) -> str:
    return (utcnow() - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S") + "+00:00"


def ssh_fail(ip: str, user: str, minutes_ago: float = 0, host: str = "web-01") -> str:
    return f"{iso(minutes_ago)} {host} sshd[811]: Failed password for {user} from {ip} port 52114 ssh2"


def ssh_ok(ip: str, user: str, minutes_ago: float = 0, host: str = "web-01") -> str:
    return f"{iso(minutes_ago)} {host} sshd[811]: Accepted password for {user} from {ip} port 52114 ssh2"

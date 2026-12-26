import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _int(name: str, default: int) -> int:
    value = os.getenv(name)
    return int(value) if value else default


def _list(name: str, default: str = "") -> list[str]:
    raw = os.getenv(name, default)
    return [item.strip() for item in raw.split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    database_url: str = field(
        default_factory=lambda: os.getenv("SENTINEL_DATABASE_URL", "sqlite:///./sentinel.db")
    )
    # Token dos coletores (agente, Wazuh, syslog). Sem ele a ingestão fica fechada.
    ingest_token: str = field(default_factory=lambda: os.getenv("SENTINEL_INGEST_TOKEN", ""))
    # Token dos analistas. Vazio = modo de desenvolvimento, com aviso no log.
    analyst_token: str = field(default_factory=lambda: os.getenv("SENTINEL_ANALYST_TOKEN", ""))
    # Um token por pessoa: "ana:token1,bruno:token2". O nome no histórico vem do token.
    analyst_tokens: list[str] = field(default_factory=lambda: _list("SENTINEL_ANALYST_TOKENS"))
    rules_dir: Path = field(
        default_factory=lambda: Path(os.getenv("SENTINEL_RULES_DIR", str(BASE_DIR / "rules")))
    )
    geoip_file: Path = field(
        default_factory=lambda: Path(
            os.getenv("SENTINEL_GEOIP_FILE", str(BASE_DIR / "data" / "geoip.csv"))
        )
    )
    business_hours_start: int = field(default_factory=lambda: _int("SENTINEL_HOURS_START", 7))
    business_hours_end: int = field(default_factory=lambda: _int("SENTINEL_HOURS_END", 20))
    weekend_alerts: bool = field(
        default_factory=lambda: os.getenv("SENTINEL_WEEKEND_ALERTS", "true").lower() == "true"
    )
    timezone: str = field(default_factory=lambda: os.getenv("SENTINEL_TZ", "America/Sao_Paulo"))
    # Contas de serviço que logam de madrugada por natureza (backup, CI).
    off_hours_allowlist: list[str] = field(
        default_factory=lambda: _list("SENTINEL_OFF_HOURS_ALLOW", "backup,svc-ci")
    )
    brute_force_threshold: int = field(default_factory=lambda: _int("SENTINEL_BF_THRESHOLD", 10))
    brute_force_window_min: int = field(default_factory=lambda: _int("SENTINEL_BF_WINDOW", 5))
    spray_users_threshold: int = field(default_factory=lambda: _int("SENTINEL_SPRAY_USERS", 5))
    travel_speed_kmh: int = field(default_factory=lambda: _int("SENTINEL_TRAVEL_KMH", 900))
    incident_merge_hours: int = field(default_factory=lambda: _int("SENTINEL_MERGE_HOURS", 2))
    cors_origins: list[str] = field(
        default_factory=lambda: _list("SENTINEL_CORS", "http://localhost:4200")
    )

    def __post_init__(self) -> None:
        for item in self.analyst_tokens:
            name, sep, token = item.partition(":")
            if not (name.strip() and sep and token.strip()):
                raise ValueError("SENTINEL_ANALYST_TOKENS deve seguir o formato nome:token,nome:token")

    @property
    def analysts(self) -> dict[str, str]:
        pairs = (item.partition(":") for item in self.analyst_tokens)
        return {name.strip(): token.strip() for name, _, token in pairs}

    @property
    def requires_analyst_token(self) -> bool:
        return bool(self.analyst_token or self.analyst_tokens)


settings = Settings()

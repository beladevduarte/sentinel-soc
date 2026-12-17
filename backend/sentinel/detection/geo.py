"""Geolocalização por faixa de IP, sem serviço externo.

O CSV que acompanha o projeto usa as faixas de documentação (RFC 5737) para a
demonstração. Em produção, troque por uma exportação do GeoLite2 no mesmo
formato (`cidr,city,country,lat,lon`).
"""

from __future__ import annotations

import csv
import ipaddress
import math
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path


@dataclass(frozen=True)
class Location:
    city: str
    country: str
    lat: float
    lon: float


class GeoIP:
    def __init__(self, path: Path):
        self._ranges: list[tuple[ipaddress._BaseNetwork, Location]] = []
        if path.exists():
            with path.open(encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    net = ipaddress.ip_network(row["cidr"], strict=False)
                    loc = Location(row["city"], row["country"], float(row["lat"]), float(row["lon"]))
                    self._ranges.append((net, loc))
        # Rede mais específica primeiro.
        self._ranges.sort(key=lambda item: item[0].prefixlen, reverse=True)

    @lru_cache(maxsize=4096)  # noqa: B019  instância única por processo
    def lookup(self, ip: str) -> Location | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, loc in self._ranges:
            if addr.version == net.version and addr in net:
                return loc
        return None


def distance_km(a: Location, b: Location) -> float:
    """Distância de grande círculo (haversine)."""
    r = 6371.0
    p1, p2 = math.radians(a.lat), math.radians(b.lat)
    dp = p2 - p1
    dl = math.radians(b.lon - a.lon)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(h))

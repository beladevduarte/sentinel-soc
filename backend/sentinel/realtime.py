"""Barramento de eventos em tempo real para o painel (Server-Sent Events).

A ingestão roda em threads do FastAPI; os assinantes vivem no loop asyncio.
`publish` usa `call_soon_threadsafe` para atravessar essa fronteira.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import time
from typing import Any


class EventBus:
    def __init__(self, max_queue: int = 500):
        self._loop: asyncio.AbstractEventLoop | None = None
        self._subscribers: set[asyncio.Queue[str]] = set()
        self._max_queue = max_queue

    def bind(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    @property
    def subscribers(self) -> int:
        return len(self._subscribers)

    def subscribe(self) -> asyncio.Queue[str]:
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=self._max_queue)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[str]) -> None:
        self._subscribers.discard(queue)

    def publish(self, kind: str, payload: dict[str, Any]) -> None:
        message = f"event: {kind}\ndata: {json.dumps(payload, default=str)}\n\n"
        if self._loop is None or self._loop.is_closed():
            return
        self._loop.call_soon_threadsafe(self._fan_out, message)

    def _fan_out(self, message: str) -> None:
        for queue in list(self._subscribers):
            if queue.full():
                # Painel lento não segura a ingestão: descarta o mais antigo.
                queue.get_nowait()
            queue.put_nowait(message)


class TicketStore:
    """Tickets de uso único para abrir o stream.

    O EventSource do navegador não envia cabeçalhos, então o token do analista
    não pode ir no Authorization. Em vez de colocar o token na URL (onde ele
    acaba em logs de proxy), o painel troca o token por um ticket que vale uma
    vez e expira em 30 segundos.
    """

    def __init__(self, ttl: float = 30.0):
        self.ttl = ttl
        self._tickets: dict[str, float] = {}

    def issue(self) -> str:
        self._purge()
        ticket = secrets.token_urlsafe(24)
        self._tickets[ticket] = time.monotonic() + self.ttl
        return ticket

    def redeem(self, ticket: str) -> bool:
        self._purge()
        return self._tickets.pop(ticket, None) is not None

    def _purge(self) -> None:
        now = time.monotonic()
        for key in [k for k, exp in self._tickets.items() if exp < now]:
            self._tickets.pop(key, None)

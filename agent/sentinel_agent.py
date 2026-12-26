#!/usr/bin/env python3
"""Agente de coleta do Sentinel SOC.

Acompanha arquivos de log (como `tail -F`), agrupa as linhas novas e envia em
lotes para a API. Só usa a biblioteca padrão, então roda em qualquer servidor
com Python 3.9+ sem instalar nada.

    python sentinel_agent.py --url http://soc:8000 --token $TOKEN \\
        --watch /var/log/auth.log:syslog --watch /var/log/nginx/access.log:nginx

A posição lida de cada arquivo fica em um arquivo de estado; depois de um
reinício o agente continua de onde parou. Rotação de log (arquivo trocado ou
truncado) é detectada pelo inode e pelo tamanho.

Um lote que falhou é reenviado igual, com o mesmo identificador: se a API gravou e
só a resposta se perdeu, ela reconhece o reenvio e não conta os eventos de novo.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

FORMATS = {"syslog", "nginx"}


@dataclass
class Watched:
    path: str
    fmt: str
    inode: int = 0
    offset: int = 0
    # Lote lido e ainda não confirmado pela API, e a posição que vai para o arquivo de estado.
    pending: list[str] | None = None
    batch_id: str = ""
    confirmed: tuple[int, int] = (0, 0)


def load_state(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_state(path: str, watched: list[Watched]) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({w.path: {"inode": w.confirmed[0], "offset": w.confirmed[1]} for w in watched}, fh)
    os.replace(tmp, path)


def read_new_lines(w: Watched, max_lines: int) -> list[str]:
    try:
        st = os.stat(w.path)
    except FileNotFoundError:
        return []
    if st.st_ino != w.inode or st.st_size < w.offset:
        # arquivo novo depois da rotação: começa do início
        w.inode, w.offset = st.st_ino, 0
    if st.st_size == w.offset:
        return []
    lines = []
    with open(w.path, encoding="utf-8", errors="replace") as fh:
        fh.seek(w.offset)
        while len(lines) < max_lines:
            line = fh.readline()
            if not line or not line.endswith("\n"):
                break  # linha incompleta fica para a próxima leitura
            lines.append(line.rstrip("\n"))
            w.offset = fh.tell()
    return lines


def make_batch_id(host: str, w: Watched, lines: list[str]) -> str:
    # A posição entra na conta: linhas repetidas em outro ponto do arquivo são outro lote.
    origin = json.dumps([host, w.path, w.inode, w.offset, lines])
    return hashlib.sha256(origin.encode()).hexdigest()


def utc_offset_min() -> int:
    return time.localtime().tm_gmtoff // 60


def collect(w: Watched, host: str, max_lines: int, deliver) -> None:
    """Lê um lote e entrega. Enquanto a entrega falhar, o mesmo lote é repetido."""
    if w.pending is None:
        lines = read_new_lines(w, max_lines)
        if not lines:
            return
        w.pending, w.batch_id = lines, make_batch_id(host, w, lines)
    if deliver(w):
        w.pending, w.confirmed = None, (w.inode, w.offset)


def send(url: str, token: str, fmt: str, host: str, lines: list[str], batch_id: str = "",
         retries: int = 5) -> bool:
    body = json.dumps({"format": fmt, "host": host, "lines": lines, "batch_id": batch_id,
                       "utc_offset_min": utc_offset_min()}).encode()
    req = urllib.request.Request(
        url.rstrip("/") + "/api/v1/ingest", data=body, method="POST",
        headers={"Content-Type": "application/json", "X-Sentinel-Token": token},
    )
    delay = 1.0
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                result = json.loads(resp.read())
                print(f"[agente] {fmt}: {result['events']} eventos, {result['alerts']} alertas",
                      flush=True)
                return True
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 401, 403, 422):
                print(f"[agente] recusado pela API ({exc.code}); verifique token e formato",
                      file=sys.stderr)
                return False
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            print(f"[agente] tentativa {attempt + 1} falhou: {exc}", file=sys.stderr)
        time.sleep(delay)
        delay = min(delay * 2, 30)
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Agente de coleta do Sentinel SOC")
    parser.add_argument("--url", default=os.getenv("SENTINEL_URL", "http://localhost:8000"))
    parser.add_argument("--token", default=os.getenv("SENTINEL_INGEST_TOKEN", ""))
    parser.add_argument("--host", default=socket.gethostname())
    parser.add_argument("--watch", action="append", required=True,
                        help="caminho:formato, formato = syslog ou nginx")
    parser.add_argument("--state", default=".sentinel-agent.json")
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--batch", type=int, default=500)
    parser.add_argument("--from-start", action="store_true",
                        help="envia o conteúdo já existente (padrão: só linhas novas)")
    parser.add_argument("--once", action="store_true", help="lê uma vez e sai")
    args = parser.parse_args(argv)

    state = load_state(args.state)
    watched = []
    for spec in args.watch:
        path, _, fmt = spec.rpartition(":")
        if fmt not in FORMATS or not path:
            parser.error(f"--watch inválido: {spec}")
        w = Watched(path, fmt)
        if path in state:
            w.inode, w.offset = state[path]["inode"], state[path]["offset"]
        elif not args.from_start and os.path.exists(path):
            st = os.stat(path)
            w.inode, w.offset = st.st_ino, st.st_size
        w.confirmed = (w.inode, w.offset)
        watched.append(w)

    def deliver(w: Watched) -> bool:
        return send(args.url, args.token, w.fmt, args.host, w.pending or [], w.batch_id)

    while True:
        for w in watched:
            collect(w, args.host, args.batch, deliver)
        save_state(args.state, watched)
        if args.once:
            return 0
        time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())

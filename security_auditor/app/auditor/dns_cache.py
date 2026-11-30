"""Cache local das consultas de DNS das últimas 24 h, para buscar no servidor só o que é novo.

Sem cache, cada verificação baixava de novo as últimas 24 h inteiras (até 20 mil consultas por cliente). Com
ele, cada rodada pede ao AdGuard/Pi-hole só as consultas depois da última guardada, e a análise continua vendo a
janela inteira. Isso permite o vigia de DNS rodar a cada poucos minutos.

Formato pensado para cartão SD: um arquivo por hora e por fonte (servidor + cliente), em que cada rodada só
acrescenta as linhas novas; arquivos de horas que saíram da janela são apagados inteiros. Nada é reescrito.

Fica em ``/data`` (cache do add-on), como o resto do estado: nunca sai da instalação. A chave de cada fonte é o
tipo do servidor, o host e o IP do cliente, sem usuário nem senha.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

_LOGGER = logging.getLogger(__name__)

CACHE_VERSION = 1
KEEP = timedelta(hours=25)  # uma hora a mais que a janela: o arquivo da hora mais antiga ainda serve
_HOUR_FILE = re.compile(r"^(\d{10})\.jsonl$")


def source_key(kind: str, host: str, client: str) -> str:
    return f"{kind}|{host.lower()}|{client}"


class QueryCache:
    """Consultas por fonte. Cada linha: [epoch, domínio, bloqueada, tipo]."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._state_path = root / "estado.json"
        self._state = self._load_state()

    # --- estado: última consulta guardada de cada fonte ------------------------------------------------------
    def _load_state(self) -> dict[str, Any]:
        try:
            data = json.loads(self._state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"versao": CACHE_VERSION, "fontes": {}}
        if not isinstance(data, dict) or data.get("versao") != CACHE_VERSION:
            return {"versao": CACHE_VERSION, "fontes": {}}
        data.setdefault("fontes", {})
        return data

    def _dir(self, key: str) -> Path:
        return self.root / hashlib.sha256(key.encode()).hexdigest()[:16]

    def since(self, key: str, now: datetime, window: timedelta) -> datetime:
        """De quando buscar: a última consulta guardada (se ainda estiver na janela) ou o começo da janela."""
        start = now - window
        last = (self._state["fontes"].get(key) or {}).get("ultima")
        if isinstance(last, (int, float)):
            ts = datetime.fromtimestamp(float(last), UTC)
            if ts > start:
                return ts
        return start

    def add(self, key: str, rows: Iterable[tuple[datetime, str, bool, str]]) -> int:
        """Guarda as consultas mais novas que a última guardada; devolve quantas entraram."""
        info = self._state["fontes"].setdefault(key, {})
        last = float(info.get("ultima") or 0)
        by_hour: dict[str, list[str]] = {}
        newest = last
        count = 0
        for ts, domain, blocked, qtype in rows:
            epoch = ts.timestamp()
            if epoch <= last:
                continue  # já guardada (o servidor devolve a partir da última, inclusive)
            hour = ts.astimezone(UTC).strftime("%Y%m%d%H")
            by_hour.setdefault(hour, []).append(json.dumps([round(epoch, 3), domain, bool(blocked), qtype]))
            newest = max(newest, epoch)
            count += 1
        if by_hour:
            folder = self._dir(key)
            folder.mkdir(parents=True, exist_ok=True)
            for hour, lines in by_hour.items():
                with (folder / f"{hour}.jsonl").open("a", encoding="utf-8") as fh:
                    fh.write("\n".join(lines) + "\n")
        info["ultima"] = newest
        return count

    def load(self, key: str, now: datetime, window: timedelta) -> list[tuple[datetime, str, bool, str]]:
        """Consultas guardadas da fonte dentro da janela (sem repetidas)."""
        start = (now - window).timestamp()
        out: list[tuple[datetime, str, bool, str]] = []
        seen: set[tuple[float, str, str]] = set()
        folder = self._dir(key)
        if not folder.is_dir():
            return out
        for path in sorted(folder.iterdir()):
            if not _HOUR_FILE.match(path.name):
                continue
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except OSError:
                continue
            for line in lines:
                try:
                    epoch, domain, blocked, qtype = json.loads(line)
                    epoch = float(epoch)
                except (ValueError, TypeError):
                    continue  # linha cortada (desligamento no meio da escrita)
                if epoch < start or (epoch, domain, qtype) in seen:
                    continue
                seen.add((epoch, domain, qtype))
                out.append((datetime.fromtimestamp(epoch, UTC), str(domain), bool(blocked), str(qtype)))
        return out

    def forget(self, key: str) -> None:
        """Esquece uma fonte (o servidor ficou inacessível ou mudou): a próxima rodada baixa a janela inteira."""
        self._state["fontes"].pop(key, None)
        folder = self._dir(key)
        if folder.is_dir():
            for path in folder.iterdir():
                path.unlink(missing_ok=True)

    def prune(self, now: datetime, keep_keys: set[str]) -> None:
        """Apaga as horas fora da janela e as fontes que não existem mais (servidor ou cliente removido)."""
        oldest = (now - KEEP).strftime("%Y%m%d%H")
        wanted = {self._dir(k).name for k in keep_keys}
        for key in list(self._state["fontes"]):
            if key not in keep_keys:
                self._state["fontes"].pop(key, None)
        if not self.root.is_dir():
            return
        for folder in self.root.iterdir():
            if not folder.is_dir():
                continue
            if folder.name not in wanted:
                for path in folder.iterdir():
                    path.unlink(missing_ok=True)
                folder.rmdir()
                continue
            for path in folder.iterdir():
                m = _HOUR_FILE.match(path.name)
                if m and m.group(1) < oldest:
                    path.unlink(missing_ok=True)

    def save(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self._state_path.with_suffix(".tmp")
        self._state["salvo_em"] = int(time.time())
        tmp.write_text(json.dumps(self._state), encoding="utf-8")
        tmp.replace(self._state_path)

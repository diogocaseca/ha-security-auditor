"""DNS incremental: cache local das 24 h, busca só do que é novo e vigia de DNS."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta

from aiohttp import web

from auditor.dns_cache import QueryCache, source_key
from auditor.models import Severity
from auditor.scanners.dns import DnsScanner
from auditor.watcher import DnsWatcher

from .conftest import make_finding
from .test_fase3 import HA_IP, QUERIES, _adguard_options, _ctx


def _fixed_adguard(rows: list, calls: list) -> web.Application:
    """AdGuard falso com horários fixos (o de test_fase3 recalcula "há N minutos" a cada pedido)."""
    expected = "Basic " + base64.b64encode(b"admin:segredo-dns").decode()

    async def querylog(request: web.Request) -> web.Response:
        assert request.headers.get("Authorization") == expected
        calls.append(dict(request.query))
        search, older = request.query.get("search", ""), request.query.get("older_than")
        entries = [{"time": ts.strftime("%Y-%m-%dT%H:%M:%S.%f") + "123+00:00",
                    "question": {"name": d + ".", "type": "A"}, "client": c,
                    "reason": "FilteredBlackList" if b else "NotFilteredNotFound"}
                   for ts, d, c, b in sorted(rows, key=lambda r: r[0], reverse=True) if search in c or search in d]
        if older:
            entries = [e for e in entries if e["time"] < older]
        page = entries[:3]
        return web.json_response({"data": page, "oldest": page[-1]["time"] if page else ""})

    app = web.Application()
    app.router.add_get("/control/querylog", querylog)
    return app


async def test_second_check_only_fetches_new_queries(aiohttp_server, tmp_path):
    now = datetime.now(UTC)
    queries = [(now - timedelta(minutes=m), d, c, b) for m, d, c, b in QUERIES]
    calls: list = []
    server = await aiohttp_server(_fixed_adguard(queries, calls))
    first = await DnsScanner().scan(_ctx(tmp_path, _adguard_options(server)))
    first_calls = len(calls)
    assert first_calls > 4  # paginou a janela inteira (páginas de 3)

    queries.append((datetime.now(UTC), "novo-servico.io", HA_IP, False))
    calls.clear()
    ctx = _ctx(tmp_path, _adguard_options(server), scan_id="2")
    second = await DnsScanner().scan(ctx)
    # No máximo duas páginas por cliente (a do que é novo e a que confirma que acabou), contra a janela inteira.
    assert len(calls) <= 4 < first_calls
    domains = {d["dominio"]: d for d in ctx.components[("rede", "dns")]["dominios"]}
    # A janela continua inteira: as consultas antigas vêm do cache, a nova do servidor.
    assert domains["api.fabricante.com"]["consultas"] == 2 and "novo-servico.io" in domains
    assert {f.rule_id for f in first} - {"auditor.dns.novos"} <= {f.rule_id for f in second}


def test_cache_keeps_window_and_survives_a_cut_line(tmp_path):
    now = datetime.now(UTC)
    cache = QueryCache(tmp_path)
    key = source_key("adguard", "Adguard.local", HA_IP)
    assert cache.since(key, now, timedelta(hours=24)) == now - timedelta(hours=24)
    rows = [(now - timedelta(hours=30), "velho.com", False, "A"), (now - timedelta(minutes=5), "a.com", False, "A"),
            (now - timedelta(minutes=1), "b.com", True, "AAAA")]
    assert cache.add(key, rows) == 3
    assert cache.add(key, rows) == 0  # mesmas consultas de novo: nada entra
    cache.save()
    # Desligamento no meio da escrita: linha cortada no fim do arquivo é ignorada.
    hour_file = next(p for p in next(d for d in tmp_path.iterdir() if d.is_dir()).iterdir()
                     if p.name == (now - timedelta(minutes=1)).strftime("%Y%m%d%H") + ".jsonl")
    hour_file.write_text(hour_file.read_text() + '[1, "cort')
    again = QueryCache(tmp_path)
    assert again.since(key, now, timedelta(hours=24)) > now - timedelta(minutes=2)
    assert [d for _, d, _, _ in again.load(key, now, timedelta(hours=24))] == ["a.com", "b.com"]
    again.prune(now, set())  # fonte que não existe mais (servidor removido): sai tudo
    assert again.load(key, now, timedelta(hours=24)) == []


async def test_watch_triggers_the_dns_check_only_for_alerts(tmp_path):
    found: list = []
    calls = []

    async def peek():
        return list(found)

    async def run_job():
        calls.append(1)

    watcher = DnsWatcher(storage=None, supervisor=None, notifier=None, run_job=run_job, is_busy=lambda: False,
                         min_level="alta", interval=7200, peek=peek, peek_interval=300)
    assert await watcher.watch() is True  # nada novo
    found.append(make_finding(component="dns", component_type="rede", severity=Severity.INFO,
                              rule_id="auditor.dns.novos"))
    assert await watcher.watch() is True  # novo, mas abaixo do nível de aviso
    found.append(make_finding(component="dns", component_type="rede", severity=Severity.HIGH,
                              rule_id="auditor.dns.lista-ameacas"))
    assert await watcher.watch() is None  # daria aviso: rodar a verificação de DNS já
    busy = DnsWatcher(storage=None, supervisor=None, notifier=None, run_job=run_job, is_busy=lambda: True,
                      min_level="alta", interval=7200, peek=peek, peek_interval=300)
    assert await busy.watch() is False
    assert calls == []

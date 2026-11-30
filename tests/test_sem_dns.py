"""A verificação de DNS (AdGuard/Pi-hole) saiu na 0.35.0: nada dela pode sobrar ativo.

Instalações que vêm da 0.34 ainda têm as opções salvas, as tabelas no banco, o cache das consultas e
achados de DNS no último relatório. Tudo isso precisa ser ignorado ou limpo sem quebrar nada.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
import yaml

from auditor.config import Options
from auditor.models import ComponentType
from auditor.net import EgressDeniedError, SafeHttpClient
from auditor.scanners import default_scanners
from auditor.storage import Storage

from .conftest import make_finding
from .test_engine_web import FakeScanner, _engine

ADDON = Path(__file__).parents[1] / "security_auditor"
OLD_OPTIONS = ("adguard_url", "adguard_username", "adguard_password", "pihole_url", "pihole_password",
               "dns_client_ips", "dns_verify_tls", "intervalo_dns_minutos", "vigia_dns_minutos")


def test_config_has_no_dns_options():
    cfg = yaml.safe_load((ADDON / "config.yaml").read_text())
    for key in OLD_OPTIONS:
        assert key not in cfg["options"] and key not in cfg["schema"], key
    for lang in ("en", "pt-BR"):
        conf = yaml.safe_load((ADDON / "translations" / f"{lang}.yaml").read_text())["configuration"]
        assert not set(OLD_OPTIONS) & set(conf), lang


def test_saved_dns_options_are_ignored():
    # O Supervisor pode ainda ter as opções antigas salvas: são ignoradas (nada de senha guardada no auditor).
    opts = Options.from_dict({"adguard_url": "http://ag:3000", "adguard_password": "segredo",
                              "pihole_url": "http://pi.hole", "intervalo_dns_minutos": 30})
    assert not any(name.startswith("dns_") for name in vars(opts))


def test_no_dns_scanner():
    assert "dns" not in {s.name for s in default_scanners()}


def test_old_dns_tables_are_dropped(tmp_path):
    db = tmp_path / "db.sqlite"
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE dns_domains (domain TEXT PRIMARY KEY, first_seen TEXT)")
        conn.execute("CREATE TABLE dns_ignored (id INTEGER PRIMARY KEY, pattern TEXT)")
    storage = Storage(db, tmp_path / "reports")
    with storage._conn() as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert not {"dns_domains", "dns_ignored"} & tables
    assert "dns_ai" in tables  # respostas da IA sobre hosts dos achados continuam


async def test_partial_scan_drops_old_dns_findings(paths, storage, masker):
    old_dns = make_finding(component="dns", component_type=ComponentType.NETWORK, category="dns_novo",
                           rule_id="auditor.dns.novos", snippet="novo.com")
    engine = _engine(paths, storage, masker, Options(), [FakeScanner([make_finding(), old_dns])])
    full = await engine.run()
    assert any(f.component == "dns" for f in full.findings)  # relatório antigo (0.34) com DNS
    engine.scanners = [FakeScanner([])]
    partial = await engine.run([{"tipo": "integracao", "nome": "limpa", "mudanca": "atualizado"}])
    assert partial.kind == "parcial"
    assert not any(f.component == "dns" for f in partial.findings)
    assert any(f.component == "minha_integracao" for f in partial.findings)  # o resto da base continua


def test_http_client_never_accepts_plain_http():
    # Só a verificação de DNS (rede local) usava HTTP sem TLS.
    with pytest.raises(EgressDeniedError):
        SafeHttpClient().check_url("http://api.github.com/")


async def test_dns_routes_are_gone(aiohttp_client, storage):
    import ipaddress

    from auditor.scheduler import Scheduler
    from auditor.web import CSRF_HEADER, create_app

    app = create_app(storage, Scheduler(lambda: None, 0, False), {}, allowed_peers={ipaddress.ip_address("127.0.0.1")})
    c = await aiohttp_client(app)
    html = await (await c.get("/")).text()
    assert 'data-tab="dns"' not in html and "dns-view" not in html
    token = html.split('name="csrf-token" content="')[1].split('"')[0]
    for path in ("/api/dns/check", "/api/dns/ignorados", "/api/dns/ia"):
        assert (await c.post(path, headers={CSRF_HEADER: token}, json={})).status in (404, 405), path
    assert "dns" not in await (await c.get("/api/status")).json()

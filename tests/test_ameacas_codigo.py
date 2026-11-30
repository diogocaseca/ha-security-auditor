"""Domínios citados no código das integrações e dos cards comparados com a lista de ameaças do HaGeZi."""

from __future__ import annotations

import os
import time

from auditor import code_hosts, threat_intel
from auditor.config import Paths
from auditor.inventory import discover
from auditor.models import Severity
from auditor.scanners.code_threats import CodeThreatScanner

from .test_fase1 import RULES, _ctx


def _feed(cache_dir, name, lines):
    path = cache_dir / "listas" / f"{name}.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("# Title: teste\n" + "\n".join(lines) + "\n")
    return path


# --- Listas baixadas -------------------------------------------------------------------


async def test_lookup_matches_domain_and_subdomains_from_cache(tmp_path):
    _feed(tmp_path, "ameacas", ["malware-c2.example", "phish.test"])
    hits, ok = await threat_intel.lookup(None, tmp_path, "ameacas",
                                         {"a.b.malware-c2.example", "malware-c2.example", "github.com"})
    assert ok and hits == {"a.b.malware-c2.example": "malware-c2.example", "malware-c2.example": "malware-c2.example"}


async def test_without_list_threats_are_unavailable(tmp_path):
    assert await threat_intel.lookup(None, tmp_path, "ameacas", {"x.com"}) == ({}, False)
    assert set(threat_intel.FEEDS) == {"ameacas"}  # a lista de DNS cifrado saiu junto com a verificação de DNS


async def test_stale_list_is_downloaded_again(tmp_path):
    path = _feed(tmp_path, "ameacas", ["velho.example"])
    old = time.time() - threat_intel.FEED_TTL - 60
    os.utime(path, (old, old))

    class Http:
        urls: list = []  # noqa: RUF012 - só neste teste

        async def download(self, url, dest, max_bytes):
            Http.urls.append(url)
            dest.write_text("novo.example\n")
            return dest

    hits, _ = await threat_intel.lookup(Http(), tmp_path, "ameacas", {"novo.example", "velho.example"})
    assert Http.urls == [threat_intel.FEEDS["ameacas"][0]] and hits == {"novo.example": "novo.example"}


# --- Domínios citados no código --------------------------------------------------------


def _components(config):
    (config / "custom_components/minha").mkdir(parents=True)
    (config / "custom_components/minha/api.py").write_text(
        'URL = "https://api.minha-nuvem.com/v1"\nx = e.target\nwindow.location.app\nconsole.info("oi")\n'
        'CHAVE = "profile.name"\n')
    (config / "www/community/meu-card").mkdir(parents=True)
    (config / "www/community/meu-card/card.js").write_text('fetch("https://cdn.cardhost.io/x.js");t.length;')


def test_code_hosts_index_and_cache(tmp_path, monkeypatch):
    config, cache = tmp_path / "config", tmp_path / "cache"
    _components(config)
    index = code_hosts.build(discover(config), cache, RULES)
    assert index.per_component["integracao/minha"]["api.minha-nuvem.com"] == "custom_components/minha/api.py"
    assert "cdn.cardhost.io" in index.per_component["frontend/meu-card"]
    hosts = {h for found in index.per_component.values() for h in found}
    # Só conta nome numa URL ou sozinho entre aspas: chamadas como console.info( e performance.now() ficam de
    # fora, mesmo terminando num TLD real (.info, .now).
    for junk in ("t.length", "e.target", "window.location.app", "console.info"):
        assert junk not in hosts, junk
    assert "profile.name" in hosts  # entre aspas: entra, mas não como URL
    assert index.in_url["integracao/minha"] == {"api.minha-nuvem.com"}
    # Segunda vez: nada mudou, nada é relido.
    reads = []
    monkeypatch.setattr(code_hosts, "_scan_component", lambda *a: reads.append(a) or {})
    code_hosts.build(discover(config), cache, RULES)
    assert reads == []


async def test_code_threat_scanner(tmp_path, storage):
    config = tmp_path / "config"
    _components(config)
    paths = Paths(config_dir=config, data_dir=tmp_path / "dados", rules_dir=RULES)
    _feed(paths.cache_dir, "ameacas", ["minha-nuvem.com", "profile.name", "console.info"])
    findings = await CodeThreatScanner().scan(_ctx(paths, tmp_path, http=None, storage=storage))
    by = {f.title.split(": ", 1)[1]: f for f in findings}
    assert set(by) == {"api.minha-nuvem.com", "profile.name"}  # console.info( é chamada de função
    f = by["api.minha-nuvem.com"]
    assert f.component == "minha" and f.severity is Severity.HIGH and f.category == "lista_ameacas"
    assert f.file == "custom_components/minha/api.py" and f.line == 1 and "api.minha-nuvem.com" in f.snippet
    assert by["profile.name"].severity is Severity.MEDIUM and "só entre aspas" in by["profile.name"].explanation

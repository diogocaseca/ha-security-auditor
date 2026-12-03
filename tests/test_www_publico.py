"""Pasta www (publicada em /local/ sem login): pastas de integrações e arquivos sensíveis expostos."""

from __future__ import annotations

import json
from pathlib import Path

from auditor.config import Options
from auditor.inventory import discover
from auditor.models import ComponentType, Severity
from auditor.scanners import default_scanners
from auditor.scanners.obfuscation import ObfuscationScanner
from auditor.scanners.public_files import MAX_PER_COMPONENT, classify, scan_www

from .conftest import make_finding
from .test_engine_web import _engine


def _write(path: Path, text: str = "x") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _config(root: Path) -> Path:
    cc = root / "custom_components" / "ha_tracker"
    _write(cc / "manifest.json", json.dumps({"domain": "ha_tracker", "version": "1.0",
                                            "issue_tracker": "https://github.com/vgcouso/ha-tracker/issues"}))
    _write(cc / "__init__.py", "")
    _write(root / "www" / "ha-tracker" / "auth.js", 'localStorage.getItem("hassTokens")')
    _write(root / "www" / "genius_lyrics" / "card.js", "console.log(1)")
    _write(root / "www" / "community" / "button-card" / "button-card.js", "x")
    return root


# --- Pasta www/<nome> ligada à integração ----------------------------------------


def test_www_folder_belongs_to_matching_integration(tmp_path):
    inv = discover(_config(tmp_path))
    tracker = next(c for c in inv.integrations if c.name == "ha_tracker")
    assert tracker.extra_dirs == [tmp_path / "www" / "ha-tracker"]
    assert tmp_path / "www" / "ha-tracker" / "auth.js" in tracker.files
    assert tracker.metadata()["tambem_em"] == "www/ha-tracker"
    www = next(c for c in inv.frontend if c.name == "www")
    assert [f.name for f in www.files] == ["card.js"]  # só o que não tem dono
    assert inv.owner_of(tmp_path / "www" / "ha-tracker" / "auth.js") is tracker
    assert inv.owner_of(tmp_path / "www" / "genius_lyrics" / "card.js") is www


def test_www_folder_matches_by_repository_name(tmp_path):
    cc = tmp_path / "custom_components" / "tracker"
    _write(cc / "manifest.json", json.dumps({"domain": "tracker",
                                            "documentation": "https://github.com/dono/Meu-Painel"}))
    _write(tmp_path / "www" / "meu_painel" / "p.js")
    inv = discover(tmp_path)
    assert inv.integrations[0].extra_dirs == [tmp_path / "www" / "meu_painel"]
    assert not any(c.name == "www" for c in inv.frontend)  # nada sobrou no genérico


def test_www_symlinked_folder_is_not_attached(tmp_path):
    _config(tmp_path)
    (tmp_path / "www" / "ha_tracker").symlink_to(tmp_path / "custom_components")
    inv = discover(tmp_path)
    tracker = next(c for c in inv.integrations if c.name == "ha_tracker")
    assert tracker.extra_dirs == [tmp_path / "www" / "ha-tracker"]


async def test_obfuscation_scans_extra_dirs(tmp_path):
    _config(tmp_path)
    (tmp_path / "www" / "ha-tracker" / "helper.so").write_bytes(b"\x7fELF" + b"\0" * 60)
    inv = discover(tmp_path)
    found = ObfuscationScanner()._scan_all(inv, [c for c in inv.integrations])
    assert [(f.component, f.file) for f in found] == [("ha_tracker", "www/ha-tracker/helper.so")]


async def test_partial_scan_moves_old_www_findings(paths, storage, masker):
    _config(paths.config_dir)
    old = make_finding(component="www", component_type=ComponentType.FRONTEND, rule_id="auditor.js.acesso-token-ha",
                       file="www/ha-tracker/auth.js", snippet="hassTokens")
    other = make_finding(component="www", component_type=ComponentType.FRONTEND, file="www/genius_lyrics/card.js")

    class Base:
        name = "base"

        def __init__(self, findings):
            self.findings = findings

        async def scan(self, ctx):
            ctx.inventory()
            return list(self.findings)

    engine = _engine(paths, storage, masker, Options(), [Base([old, other])])
    await engine.run()
    new = make_finding(component="ha_tracker", rule_id="auditor.js.acesso-token-ha", file="www/ha-tracker/auth.js",
                       snippet="hassTokens")
    engine.scanners = [Base([new])]
    partial = await engine.run([{"tipo": "integracao", "nome": "ha_tracker", "mudanca": "atualizado"}])
    files = {(f.component, f.file) for f in partial.findings}
    assert ("www", "www/ha-tracker/auth.js") not in files  # não duplica no genérico
    assert ("ha_tracker", "www/ha-tracker/auth.js") in files
    assert ("www", "www/genius_lyrics/card.js") in files  # o resto do www continua


# --- Arquivos sensíveis em /local ----------------------------------------------------


def test_classify_by_name():
    assert classify("secrets.yaml") == "segredos" and classify(".env") == "segredos"
    assert classify("id_rsa") == "chave-privada" and classify("privkey.pem") == "chave-privada"
    assert classify("id_rsa.pub") is None and classify("fullchain.pem") is None and classify("cert.pem") is None
    assert classify("home-assistant_v2.db") == "banco" and classify("dados.sqlite") == "banco"
    assert classify("backup.tar") == "backup" and classify("ha.tar.gz") == "backup"
    assert classify("configuration.yaml") == "config-ha"
    assert classify("home-assistant.log") == "log" and classify("home-assistant.log.1") == "log"
    assert classify("card.js.bak") == "copia"
    assert classify("exemplo.yaml") == "yaml"
    # O que cards trazem normalmente não é achado (inclusive o .gz que o HACS gera ao lado do card).
    for name in ("button-card.js", "button-card.js.gz", "card.js.map", "logo.png", "hacs.json", "README.md"):
        assert classify(name) is None, name


def test_sensitive_files_in_www_are_reported_per_owner(tmp_path):
    _config(tmp_path)
    _write(tmp_path / "www" / "secrets.yaml", "senha: segredo-que-nao-pode-aparecer")
    _write(tmp_path / "www" / "ha-tracker" / "backup.tar")
    _write(tmp_path / "www" / "community" / "button-card" / "id_ed25519")
    _write(tmp_path / "www" / "copia" / ".git" / "config")
    _write(tmp_path / "www" / "copia" / ".storage" / "auth")
    found = {f.file: f for f in scan_www(discover(tmp_path))}
    assert set(found) == {"www/secrets.yaml", "www/ha-tracker/backup.tar",
                          "www/community/button-card/id_ed25519", "www/copia/.git", "www/copia/.storage"}
    assert found["www/secrets.yaml"].component == "www"
    assert found["www/secrets.yaml"].severity == Severity.CRITICAL
    assert found["www/ha-tracker/backup.tar"].component == "ha_tracker"
    assert found["www/community/button-card/id_ed25519"].component == "button-card"
    assert found["www/copia/.git"].rule_id == "auditor.www.git"
    assert found["www/copia/.storage"].severity == Severity.CRITICAL
    assert "/local/secrets.yaml" in found["www/secrets.yaml"].explanation
    # Só o nome: o conteúdo do arquivo nunca entra no achado.
    for f in found.values():
        assert f.snippet is None
        assert "segredo-que-nao-pode-aparecer" not in json.dumps(f.to_dict(), ensure_ascii=False)


def test_sensitive_files_are_capped_per_component(tmp_path):
    _config(tmp_path)
    for i in range(MAX_PER_COMPONENT + 10):
        _write(tmp_path / "www" / "logs" / f"dia{i:02}.log")
    found = scan_www(discover(tmp_path))
    assert len(found) == MAX_PER_COMPONENT


def test_symlinks_in_www_are_not_followed(tmp_path):
    _config(tmp_path)
    secret = _write(tmp_path / "secrets.yaml")
    (tmp_path / "www" / "segredos.yaml").symlink_to(secret)
    (tmp_path / "www" / "conf").symlink_to(tmp_path)
    assert scan_www(discover(tmp_path)) == []


def test_public_files_scanner_is_registered():
    assert "arquivos_publicos" in {s.name for s in default_scanners()}


def test_files_identical_to_the_official_release_are_skipped(tmp_path):
    # Cards que publicam exemplos em dist/ (um secrets.yaml de exemplo, YAML de controles) ou deixam o .zip da
    # release: o arquivo é do autor, igual ao do GitHub, não um dado da instalação.
    _config(tmp_path)
    _write(tmp_path / "www" / "community" / "remote" / "yaml" / "secrets.yaml")
    _write(tmp_path / "www" / "community" / "remote" / "secrets.yaml")
    official = {"www/community/remote/yaml/secrets.yaml"}
    found = [f.file for f in scan_www(discover(tmp_path), official)]
    assert found == ["www/community/remote/secrets.yaml"]  # o que não veio da release continua


def test_public_files_run_after_integrity():
    names = [s.name for s in default_scanners()]
    assert names.index("arquivos_publicos") > names.index("integridade")


def test_generic_yaml_is_low():
    from auditor.scanners.public_files import _RULES

    assert _RULES["yaml"][0] == Severity.LOW


def test_compare_card_reports_official_files(tmp_path):
    from auditor.inventory import Component
    from auditor.scanners.card_integrity import compare_card

    card = tmp_path / "config" / "www" / "community" / "remote"
    _write(card / "remote.js", "codigo")
    _write(card / "remotes" / "secrets.yaml", "exemplo")
    _write(card / "meu.yaml", "meu")
    sources = tmp_path / "src"
    _write(sources / "tree" / "dist" / "remote.js", "codigo")
    _write(sources / "tree" / "dist" / "remotes" / "secrets.yaml", "exemplo")
    comp = Component(name="remote", component_type=ComponentType.FRONTEND, path=card,
                     rel_path="www/community/remote")
    official: set[str] = set()
    found = compare_card(comp, sources, "1.0", "dono/remote", lambda a, b: "", official)
    assert official == {"www/community/remote/remote.js", "www/community/remote/remotes/secrets.yaml"}
    assert [f.file for f in found] == ["www/community/remote/meu.yaml"]  # extra: não é oficial


def test_integrity_is_discarded_when_component_changes_mid_scan(tmp_path, paths, masker):
    # Card atualizado pelo HACS enquanto a varredura completa rodava: os arquivos já são da versão nova e o
    # registro lido no início, da antiga. A comparação daria "arquivo diferente da release" (Alta) por engano.
    import os

    from auditor.i18n import Bi
    from auditor.net import SafeHttpClient
    from auditor.scanners.base import ScanContext
    from auditor.scanners.integrity import _unless_changed

    card = _write(paths.config_dir / "www" / "community" / "card" / "card.js", "v1")
    ctx = ScanContext(paths=paths, options=Options(), http=SafeHttpClient(), supervisor=None, storage=None,
                      masker=masker, workdir=tmp_path, scan_id="t")
    comp = next(c for c in ctx.inventory().frontend if c.name == "card")
    alarm = [make_finding(component="card", rule_id="auditor.integridade.card-alterado")]
    ok = Bi("verificada contra dono/card@1.0", "verified against dono/card@1.0")
    assert _unless_changed(ctx, comp, alarm, ok) == (alarm, ok)  # nada mudou: o resultado fica
    ctx.official_files.add("www/community/card/card.js")
    card.write_text("v2 maior")
    os.utime(card, ns=(1, 1))
    found, status = _unless_changed(ctx, comp, alarm, ok)
    assert found == [] and str(status).startswith("não verificada: atualizado durante a varredura")
    assert "www/community/card/card.js" not in ctx.official_files

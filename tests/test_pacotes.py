"""Código dentro de .whl, .zip e .tar.gz que vêm junto com um componente."""

from __future__ import annotations

import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from auditor.diff import compare
from auditor.models import ScanResult, Severity
from auditor.scanners import packages as mod
from auditor.scanners import static as static_mod
from auditor.tools import ToolResult

from .test_protecoes import _ctx

CLEAN = b"def soma(a, b):\n    return a + b\n"
LIBRARY = b"import subprocess\n\n\ndef f(c):\n    return subprocess.run(c, shell=True)\n"
HIDDEN = b"x = " + b" + ".join([b"chr(104)"] * 12) + b"\n"


def _zip(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return out.getvalue()


@pytest.fixture
def setup(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path)
    comp = ctx.paths.config_dir / "custom_components" / "pacoteira"
    comp.mkdir(parents=True)
    (comp / "manifest.json").write_text('{"domain": "pacoteira", "version": "1.0.0"}')
    calls: list[list[str]] = []

    async def fake_run_tool(args, **kw):
        calls.append(list(args))
        results = []
        if args[0] == "semgrep":
            for path in args:
                if path.endswith(".py") and b"shell=True" in Path(path).read_bytes():
                    results.append({"path": path, "check_id": "x.auditor.py.shell-true", "start": {"line": 5},
                                    "extra": {"metadata": {"severidade": "alta", "titulo": "Shell",
                                                           "titulo_en": "Shell EN"}}})
        return ToolResult(0, json.dumps({"results": results, "errors": []}), "")

    monkeypatch.setattr(mod, "run_tool", fake_run_tool)
    monkeypatch.setattr(static_mod, "run_tool", fake_run_tool)
    return ctx, comp, calls


def _fresh(ctx):
    """Outra varredura na mesma instalação."""
    ctx._inventory = None
    return ctx


async def test_library_features_are_grouped_and_hidden_code_stands_out(setup):
    ctx, comp, _ = setup
    (comp / "lib.whl").write_bytes(_zip({"lib/a.py": LIBRARY, "lib/b.py": CLEAN}))
    (comp / "limpa.whl").write_bytes(_zip({"limpa/a.py": CLEAN}))
    (comp / "disfarce.dat").write_bytes(_zip({"p/x.py": HIDDEN}))  # zip com outra extensão
    by_rule = {f.rule_id: f for f in await mod.PackageScanner().scan(ctx)}
    assert set(by_rule) == {mod.RULE, mod.RULE_COMMON, mod.RULE_CLEAN}
    hidden = by_rule[mod.RULE]
    assert hidden.severity == Severity.HIGH and hidden.file.endswith("pacoteira/disfarce.dat")
    assert "chr-concatenado] p/x.py:1" in hidden.snippet
    common = by_rule[mod.RULE_COMMON]
    assert common.severity == Severity.MEDIUM and "lib.whl: auditor.py.shell-true (1)" in common.snippet
    assert "Shell EN (1)" in common.en["explanation"]
    assert "limpa.whl (1)" in by_rule[mod.RULE_CLEAN].snippet


async def test_nested_tar_compiled_and_locked_packages(setup):
    ctx, comp, _ = setup
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w:gz") as tf:
        for name, data in {"../../fora.py": HIDDEN, "mod.pyc": b"\x00\x00\x00\x00"}.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    (comp / "a.zip").write_bytes(_zip({"dentro.tar.gz": tar.getvalue(),
                                       "x.zip": _zip({"y.zip": _zip({"z.py": CLEAN})})}))
    locked = bytearray(_zip({"s.py": CLEAN}))
    locked[6] |= 1  # bit "protegido por senha", no cabeçalho local e no central
    locked[locked.index(b"PK\x01\x02") + 8] |= 1
    (comp / "senha.zip").write_bytes(locked)
    (comp / "quebrado.whl").write_bytes(b"PK\x03\x04lixo")
    found = await mod.PackageScanner().scan(ctx)
    review = next(f for f in found if f.rule_id == mod.RULE)
    assert "dentro.tar.gz!/../../fora.py:1" in review.snippet and "dentro.tar.gz!/mod.pyc" in review.snippet
    unread = next(f for f in found if f.rule_id == mod.RULE_UNREAD).explanation
    assert "x.zip!/y.zip: pacote dentro de pacote" in unread
    assert "senha.zip: protegido por senha" in unread and "quebrado.whl: não abriu (BadZipFile)" in unread
    assert not list(ctx.workdir.parent.rglob("fora.py"))  # o caminho do pacote nunca vira caminho no disco
    assert not (ctx.workdir / "pacotes").exists()


async def test_second_scan_uses_the_cache(setup):
    ctx, comp, calls = setup
    (comp / "lib.whl").write_bytes(_zip({"lib/a.py": LIBRARY}))
    (comp / "copia.zip").write_bytes(_zip({"outra/a.py": LIBRARY}))
    first = await mod.PackageScanner().scan(ctx)
    assert sum(c[0] == "semgrep" for c in calls) == 1
    assert len([a for a in calls[-1] if a.endswith(".py")]) == 1  # mesmo conteúdo, uma análise só
    calls.clear()
    second = await mod.PackageScanner().scan(_fresh(ctx))
    assert not calls and [f.fingerprint for f in second] == [f.fingerprint for f in first]
    assert "subprocess" not in (ctx.paths.cache_dir / mod.CACHE).read_text()  # nenhum código guardado


async def test_what_does_not_fit_in_the_time_continues_next_scan(setup, monkeypatch):
    ctx, comp, _ = setup
    monkeypatch.setattr(mod, "BATCH", 1)
    monkeypatch.setattr(mod, "BUDGET", 0)
    (comp / "lib.whl").write_bytes(_zip({"a.py": CLEAN, "b.py": LIBRARY}))
    first = {f.rule_id: f for f in await mod.PackageScanner().scan(ctx)}
    assert "1 de 2 arquivos ficaram para a próxima varredura" in first[mod.RULE_UNREAD].explanation
    assert mod.RULE_CLEAN not in first  # não foi lido por inteiro: não pode aparecer como "nada a destacar"
    second = {f.rule_id for f in await mod.PackageScanner().scan(_fresh(ctx))}
    assert second == {mod.RULE_COMMON}


async def test_small_packages_go_first(setup, monkeypatch):
    ctx, comp, _ = setup
    monkeypatch.setattr(mod, "BATCH", 1)
    monkeypatch.setattr(mod, "BUDGET", 0)
    (comp / "a-grande.whl").write_bytes(_zip({f"{n}.py": b"x = %d\n" % n for n in range(3)}))
    (comp / "b-pequeno.zip").write_bytes(_zip({"p.py": CLEAN}))
    found = {f.rule_id: f for f in await mod.PackageScanner().scan(ctx)}
    assert "b-pequeno.zip" in found[mod.RULE_CLEAN].snippet and "a-grande" not in found[mod.RULE_CLEAN].snippet
    assert "a-grande.whl: 3 de 3" in found[mod.RULE_UNREAD].explanation


async def test_package_finding_that_changed_is_not_resolved(setup):
    ctx, comp, _ = setup
    results = []
    for files in ({"a.py": LIBRARY}, {"a.py": LIBRARY, "b.pyd": b"MZxx"}, {"a.py": CLEAN}):
        (comp / "lib.whl").write_bytes(_zip(files))
        results.append(ScanResult(scan_id=str(len(results)), started_at="x",
                                  findings=await mod.PackageScanner().scan(_fresh(ctx))))
    compare(results[1], results[0])
    assert results[1].resolved == [] and results[1].findings[0].is_new
    compare(results[2], results[1])  # deixou mesmo de ter: resolvido
    assert [r["rule_id"] for r in results[2].resolved] == [mod.RULE_COMMON]


async def test_size_limit_and_package_without_code(setup, monkeypatch):
    ctx, comp, _ = setup
    (comp / "icones.zip").write_bytes(_zip({"a.svg": b"<svg/>"}))
    assert await mod.PackageScanner().scan(ctx) == []
    monkeypatch.setattr(mod, "MAX_TOTAL", 10)
    (comp / "lib.whl").write_bytes(_zip({"a.py": LIBRARY}))
    found = await mod.PackageScanner().scan(_fresh(ctx))
    assert [f.rule_id for f in found] == [mod.RULE_UNREAD] and "grande demais" in found[0].explanation


async def test_js_semgrep_cannot_read_inside_a_package_is_searched_as_text(setup, monkeypatch):
    ctx, comp, _ = setup
    (comp / "painel.zip").write_bytes(_zip({"p.js": b"eval(atob(s))\n"}))

    async def fake_run_tool(args, **kw):
        error = {"type": "Syntax error", "path": args[-1], "message": "x"}
        return ToolResult(0, json.dumps({"results": [], "errors": [error]}), "")

    monkeypatch.setattr(static_mod, "run_tool", fake_run_tool)
    found = {f.rule_id: f for f in await mod.PackageScanner().scan(ctx)}
    assert found[mod.RULE].severity == Severity.CRITICAL
    assert "[auditor.js.ofuscacao-decodifica-e-executa] p.js:1" in found[mod.RULE].snippet
    assert "1 arquivo(s) analisado(s) só em parte" in found[mod.RULE_UNREAD].explanation

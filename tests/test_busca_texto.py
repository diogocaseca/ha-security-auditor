"""Arquivos .js que o Semgrep não leu: busca por texto, "não analisado" e nível quando ninguém confirma o arquivo."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from auditor.engine import _group_repeats, _note_official, _raise_unread
from auditor.models import Severity
from auditor.scanners import static as static_mod
from auditor.scanners.static import StaticAnalysisScanner
from auditor.scanners.text_search import search
from auditor.tools import ToolResult

from .conftest import make_finding
from .test_protecoes import _ctx

RULES = Path(__file__).parent.parent / "security_auditor" / "app" / "rules"


def _found(tmp_path: Path, code: str) -> set[str]:
    f = tmp_path / "x.js"
    f.write_text(code)
    return {r["check_id"].removeprefix("auditor.js.") for r in search(f, RULES)}


@pytest.mark.parametrize(("code", "rules"), [
    ("eval(x)", {"eval-dinamico"}),
    ("a;(0,eval)(x)", {"eval-dinamico"}),
    ("window.eval(x)", {"eval-dinamico"}),
    ("var f=new Function('hass',c)", {"eval-dinamico"}),
    ("return Function(`return ${i}`)()", {"eval-dinamico"}),
    ("return Function(`return $`+i)()", {"eval-dinamico"}),
    ("eval(atob('YWxlcnQ='))", {"eval-dinamico", "ofuscacao-decodifica-e-executa"}),
    ("var q=atob(s);q=q.trim();eval(q)", {"eval-dinamico", "ofuscacao-decodifica-e-executa"}),
    ("setTimeout(atob(s),1)", {"ofuscacao-decodifica-e-executa"}),
    ("import('https://cdn.exemplo.com/a.js')", {"codigo-remoto"}),
    ("fetch('https://webhook.site/abc')", {"destino-suspeito"}),
    ("localStorage.getItem('hassTokens')", {"acesso-token-ha"}),
    ("this.hass?.auth?.data?.access_token", {"acesso-token-ha"}),
    # O que não conta
    ("Function('return this')()", set()),
    ("return this||Function(`return this`)()", set()),
    ("var k=/FileTime|Function(?:Address|End)?|Goto/", set()),
    ("eval('1+1')", set()),
    ("class P{eval(a,b){return a}}", set()),
    ("p.eval(x);medieval(x);x instanceof Function", set()),
    ("setTimeout(()=>atob(s),1)", set()),
    ("import('./a.js')", set()),
])
def test_signs_found_as_text(tmp_path, code, rules):
    assert _found(tmp_path, code) == rules


def test_position_matches_semgrep_format(tmp_path):
    f = tmp_path / "x.js"
    f.write_text("// ação\nlet é = 1; eval(x)\n")
    (hit,) = search(f, RULES)
    assert (hit["start"]["line"], hit["start"]["col"]) == (2, 12)
    assert f.read_bytes()[hit["start"]["offset"]:].startswith(b"eval(x)")
    assert hit["extra"]["metadata"]["titulo_en"]  # os textos vêm da regra do Semgrep


async def _scan(tmp_path, monkeypatch, errors, results=()):
    ctx = _ctx(tmp_path)
    card = ctx.paths.config_dir / "www" / "community" / "cartao"
    card.mkdir(parents=True)
    (card / "cartao.js").write_text("eval(x);\nimport('https://cdn.exemplo.com/a.js')\n")

    async def fake_run_tool(args, **kw):
        path = args[-1]
        return ToolResult(1, json.dumps({
            "results": [{**r, "path": path} for r in results],
            "errors": [{"type": e, "path": path, "message": "x"} for e in errors]}), "")

    monkeypatch.setattr(static_mod, "run_tool", fake_run_tool)
    return await StaticAnalysisScanner().scan(ctx)


async def test_file_semgrep_could_not_read_is_searched_and_says_so(tmp_path, monkeypatch):
    found = {f.rule_id: f for f in await _scan(tmp_path, monkeypatch, ["Syntax error"])}
    assert set(found) == {"auditor.js.eval-dinamico", "auditor.js.codigo-remoto", "auditor.analise-incompleta"}
    assert "busca de texto" in found["auditor.js.eval-dinamico"].explanation
    assert "text search" in found["auditor.js.eval-dinamico"].en["explanation"]
    unread = found["auditor.analise-incompleta"]
    assert unread.title == "Arquivo não analisado pelo Semgrep" and unread.extra["cego"]


async def test_partial_parsing_is_not_searched(tmp_path, monkeypatch):
    found = await _scan(tmp_path, monkeypatch, ["PartialParsing"])
    assert [f.title for f in found] == ["Arquivo analisado só em parte"]


async def test_rule_semgrep_already_matched_is_not_repeated(tmp_path, monkeypatch):
    hit = {"check_id": "app.rules.auditor.js.eval-dinamico", "start": {"line": 1, "col": 1, "offset": 0},
           "end": {"line": 1, "col": 8}}
    found = await _scan(tmp_path, monkeypatch, ["Timeout"], [hit])
    evals = [f for f in found if f.rule_id == "auditor.js.eval-dinamico"]
    assert len(evals) == 1 and "busca de texto" not in evals[0].explanation
    assert any(f.rule_id == "auditor.js.codigo-remoto" for f in found)


def _unread(file: str, component: str = "c", **extra):
    return make_finding(component=component, rule_id="auditor.analise-incompleta", severity=Severity.INFO, file=file,
                        line=1, extra={"fingerprint_key": "incompleta", "chave_estavel": True, **extra})


def test_unread_file_nobody_confirmed_goes_up():
    findings = _group_repeats([_unread("a/oficial.js", "a", cego=True), _unread("b/solto.js", "b", cego=True),
                               _unread("b/parcial.js", "b"), _unread("d/parcial.js", "d")])
    assert len(findings) == 4  # "não analisado" e "só em parte" não se misturam no mesmo achado
    official = {"a/oficial.js"}
    for _ in range(2):  # na varredura parcial os achados que vêm da base passam aqui de novo
        _note_official(findings, official)
        _raise_unread(findings, official)
        official = {"outro.js"}
    assert {f.file: f.severity for f in findings} == {
        "a/oficial.js": Severity.INFO, "b/solto.js": Severity.MEDIUM, "b/parcial.js": Severity.INFO,
        "d/parcial.js": Severity.INFO}
    assert next(f for f in findings if f.file == "b/solto.js").explanation.count("não foi confirmado") == 1


def test_without_integrity_nothing_goes_up():
    f = _unread("b/solto.js", cego=True)
    _raise_unread([f], set())
    assert f.severity == Severity.INFO

"""Arquivo que o Semgrep não terminou numa rodada: os achados anteriores dele continuam se nada mudou."""

from __future__ import annotations

from auditor.config import Options
from auditor.models import Severity

from .conftest import make_finding
from .test_engine_web import _engine

FILE = "custom_components/studio/www/vendor/pdf.worker.min.js"


class Scanner:
    name = "falso"

    def __init__(self, findings, print_="foto-1"):
        self.findings, self.print_ = findings, print_

    async def scan(self, ctx):
        ctx.register_component("integracao", "studio", impressao=self.print_)
        return list(self.findings)


def _eval():
    return make_finding(component="studio", rule_id="auditor.js.eval-dinamico", category="execucao_dinamica",
                        severity=Severity.MEDIUM, file=FILE, line=3, snippet="new Function(x)", source="semgrep")


def _incomplete():
    return make_finding(component="studio", rule_id="auditor.analise-incompleta", category="analise_incompleta",
                        severity=Severity.INFO, file=FILE, line=None, snippet=None, source="semgrep",
                        extra={"fingerprint_key": "incompleta", "chave_estavel": True})


async def test_finding_is_kept_when_semgrep_does_not_finish_an_unchanged_file(paths, storage, masker):
    engine = _engine(paths, storage, masker, Options(), [Scanner([_eval(), _incomplete()])])
    first = await engine.run()
    engine.scanners = [Scanner([_incomplete()])]  # desta vez o tempo estourou justo na regra do eval
    second = await engine.run()
    kept = [f for f in second.findings if f.rule_id == "auditor.js.eval-dinamico"]
    assert len(kept) == 1 and not kept[0].is_new
    assert kept[0].extra["varredura_anterior"] == first.scan_id
    assert "não terminou este arquivo" in kept[0].explanation
    assert second.resolved == []


async def test_finding_is_not_kept_when_the_component_changed(paths, storage, masker):
    engine = _engine(paths, storage, masker, Options(), [Scanner([_eval(), _incomplete()])])
    await engine.run()
    engine.scanners = [Scanner([_incomplete()], print_="foto-2")]  # atualizado: o código pode ser outro
    second = await engine.run()
    assert not any(f.rule_id == "auditor.js.eval-dinamico" for f in second.findings)
    assert [r["rule_id"] for r in second.resolved] == ["auditor.js.eval-dinamico"]


async def test_finding_is_not_kept_when_the_file_was_analysed_whole(paths, storage, masker):
    engine = _engine(paths, storage, masker, Options(), [Scanner([_eval(), _incomplete()])])
    await engine.run()
    engine.scanners = [Scanner([])]  # analisado por inteiro e sem o eval: resolvido de verdade
    second = await engine.run()
    assert not any(f.component == "studio" and f.rule_id != "auditor.analise-incompleta" for f in second.findings)


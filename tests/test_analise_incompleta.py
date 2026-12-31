"""Arquivo que o Semgrep não terminou numa rodada: os achados anteriores dele continuam se nada mudou."""

from __future__ import annotations

from auditor.config import Options
from auditor.models import Severity
from auditor.scanners.static import _TEXT_NOTE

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
    assert [e["etapa"] for e in first.details["etapas"]] == ["falso"]  # o motor mede cada scanner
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



async def test_finding_from_older_rules_is_not_kept(paths, storage, masker, monkeypatch):
    # 17/12: o "script de endereço externo" do plotly (ícone .svg do jsdelivr), corrigido na 0.37.4, seguia no
    # relatório como "achado da varredura anterior": o arquivo nunca termina (erro de sintaxe) e o achado antigo
    # era mantido para sempre. Só fica o que as mesmas regras acharam.
    from auditor import engine as engine_mod

    engine = _engine(paths, storage, masker, Options(), [Scanner([_eval(), _incomplete()])])
    monkeypatch.setattr(engine_mod, "__version__", "0.37.3")
    first = await engine.run()
    assert next(f for f in first.findings if f.rule_id == "auditor.js.eval-dinamico").extra["versao_regras"] == "0.37.3"
    monkeypatch.setattr(engine_mod, "analysis_key", lambda rules_dir: "outras:1")  # a regra mudou e não acha mais
    engine.scanners = [Scanner([_incomplete()])]
    second = await engine.run()
    assert not any(f.rule_id == "auditor.js.eval-dinamico" for f in second.findings)
    assert [r["rule_id"] for r in second.resolved] == ["auditor.js.eval-dinamico"]


async def test_finding_survives_an_auditor_update_with_the_same_rules(paths, storage, masker, monkeypatch):
    # 26/12: da 0.40.6 para a 0.40.7, com as mesmas regras, o eval do doom e a cadeia Crítica sumiram do relatório.
    from auditor import engine as engine_mod

    engine = _engine(paths, storage, masker, Options(), [Scanner([_eval(), _incomplete()])])
    monkeypatch.setattr(engine_mod, "__version__", "0.40.8")
    await engine.run()
    monkeypatch.setattr(engine_mod, "__version__", "0.41.0")
    engine.scanners = [Scanner([_incomplete()])]
    second = await engine.run()
    assert [f.extra["versao_regras"] for f in second.findings if f.rule_id == "auditor.js.eval-dinamico"] == ["0.40.8"]


async def test_finding_saved_before_the_rules_key_existed(paths, storage, masker, monkeypatch):
    from auditor import engine as engine_mod

    for version, expected in (("0.40.7", 1), ("0.37.3", 0)):
        engine = _engine(paths, storage, masker, Options(), [Scanner([_eval(), _incomplete()])])
        monkeypatch.setattr(engine_mod, "__version__", version)
        first = await engine.run()
        for f in first.findings:
            f.extra.pop("regras", None)  # como a versão antiga salvava
        storage.save_scan(first)
        engine.scanners = [Scanner([_incomplete()])]
        monkeypatch.setattr(engine_mod, "analysis_key", lambda rules_dir: engine_mod._SAME_RULES_KEY)
        second = await engine.run()
        assert sum(f.rule_id == "auditor.js.eval-dinamico" for f in second.findings) == expected


def test_rules_key_changes_with_rules_and_revision(tmp_path, monkeypatch):
    from auditor.scanners import static as static_mod

    rule = tmp_path / "semgrep" / "javascript" / "r.yaml"
    rule.parent.mkdir(parents=True)
    rule.write_text("a")
    first = static_mod.analysis_key(tmp_path)
    assert static_mod.analysis_key(tmp_path) == first
    rule.write_text("b")
    second = static_mod.analysis_key(tmp_path)
    monkeypatch.setattr(static_mod, "RESULT_REVISION", 2)
    assert len({first, second, static_mod.analysis_key(tmp_path)}) == 3


async def test_kept_finding_keeps_its_origin_version(paths, storage, masker):
    # Mantido numa rodada, continua com a versão de quem o achou: não "renova" a cada varredura.
    from auditor import __version__

    engine = _engine(paths, storage, masker, Options(), [Scanner([_eval(), _incomplete()])])
    await engine.run()
    engine.scanners = [Scanner([_incomplete()])]
    second = await engine.run()
    third = await engine.run()
    for r in (second, third):
        (kept,) = [f for f in r.findings if f.rule_id == "auditor.js.eval-dinamico"]
        assert kept.extra["versao_regras"] == __version__
        assert kept.explanation.count("Achado da varredura anterior") == 1  # a nota não se acumula


async def test_finding_in_a_file_that_ran_out_of_time_is_not_resolved(paths, storage, masker, monkeypatch):
    # 22/12: depois de atualizar o auditor, o eval do history-explorer-card saiu como "resolvido", mas o Semgrep
    # só não tinha terminado o arquivo.
    from auditor import engine as engine_mod

    slow = _incomplete()
    slow.extra["erro"] = "Timeout"
    chain = make_finding(component="studio", rule_id="auditor.cadeia.escondido-e-perigoso", category="cadeia",
                         severity=Severity.CRITICAL, file=None, line=None, snippet=None, source="auditor")
    other = make_finding(component="studio", rule_id="auditor.js.eval-dinamico", category="execucao_dinamica",
                         severity=Severity.MEDIUM, file="custom_components/studio/www/b.js", line=1,
                         snippet="eval(y)", source="semgrep")
    engine = _engine(paths, storage, masker, Options(), [Scanner([_eval(), other, _incomplete()])])
    monkeypatch.setattr(engine_mod, "__version__", "0.40.3")
    monkeypatch.setattr(engine_mod, "build_chains", lambda found: [chain])
    change = make_finding(component="studio", rule_id="auditor.capacidade-nova", category="capacidade",
                          severity=Severity.MEDIUM, file=None, line=None, snippet=None, source="auditor")
    monkeypatch.setattr(engine_mod, "capability_changes", lambda *a, **kw: [change])
    await engine.run()
    monkeypatch.setattr(engine_mod, "analysis_key", lambda rules_dir: "outras:1")
    monkeypatch.setattr(engine_mod, "build_chains", lambda found: [])
    monkeypatch.setattr(engine_mod, "capability_changes", lambda *a, **kw: [])
    engine.scanners = [Scanner([slow])]
    second = await engine.run()
    assert not any(f.rule_id == "auditor.js.eval-dinamico" for f in second.findings)
    # Só o do arquivo que foi analisado por inteiro conta como resolvido.
    assert [r["file"] for r in second.resolved] == ["custom_components/studio/www/b.js"]


async def test_text_search_finding_that_is_gone_is_not_kept(paths, storage, masker):
    # 31/12: falsos positivos da busca por texto (cafe, plotly) ficam em arquivos que o Semgrep nunca lê; mantidos
    # como "da varredura anterior", continuariam no relatório mesmo depois de corrigidos.
    marked, old = _eval(), _eval()
    marked.extra["texto"] = True
    old.snippet, old.explanation = "Function(y)", old.explanation + _TEXT_NOTE[0]  # 0.42.0: só a nota, sem a marca
    engine = _engine(paths, storage, masker, Options(), [Scanner([marked, old, _incomplete()])])
    await engine.run()
    engine.scanners = [Scanner([_incomplete()])]
    second = await engine.run()
    assert not any(f.rule_id == "auditor.js.eval-dinamico" for f in second.findings)

"""Perfil de capacidades, cadeias de comportamento e capacidade nova trazida por atualização."""

from __future__ import annotations

import itertools

import pytest

from auditor.capabilities import build_chains, profile
from auditor.config import AllowlistEntry, Options
from auditor.models import Severity
from auditor.report import render_html

from .conftest import make_finding
from .test_engine_web import _engine


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    ticks, ids = itertools.count(), itertools.count()
    monkeypatch.setattr("auditor.engine.utcnow_iso", lambda: f"2026-11-18T10:{next(ticks):02d}:00+00:00")
    monkeypatch.setattr("auditor.engine.new_scan_id", lambda: f"20261118T10{next(ids):04d}000000Z")


def _f(component, rule, line=1, **kw):
    return make_finding(component=component, rule_id=rule, file=f"custom_components/{component}/x.py", line=line,
                        snippet=f"{rule}({line})", **kw)


SECRETS = "auditor.py.acesso-secrets-yaml"
URL = "auditor.py.url-fixa"
EVAL = "auditor.py.eval-dinamico"
SHELL = "auditor.py.execucao-de-comandos"


def test_profile_and_chains():
    findings = [_f("ladra", SECRETS), _f("ladra", URL, 2), _f("normal", URL), _f("normal", SHELL, 2),
                _f("escondida", "auditor.ofuscacao.chr-concatenado"), _f("escondida", SHELL, 2),
                _f("baixa", URL), _f("baixa", EVAL, 2)]
    prof = profile(findings)
    assert set(prof[("integracao", "ladra")]) == {"segredos", "rede"}
    assert set(prof[("integracao", "normal")]) == {"rede", "shell"}
    chains = {(f.component, f.rule_id): f for f in build_chains(findings)}
    assert set(chains) == {("ladra", "auditor.cadeia.segredos-e-rede"),
                           ("escondida", "auditor.cadeia.escondido-e-perigoso"),
                           ("baixa", "auditor.cadeia.rede-e-execucao")}
    ladra = chains[("ladra", "auditor.cadeia.segredos-e-rede")]
    assert ladra.severity is Severity.CRITICAL and "custom_components/ladra/x.py:1" in ladra.snippet
    assert "[reads secrets or tokens]" in ladra.en["snippet"]


class Scanner:
    name = "falso"

    def __init__(self, version, findings):
        self.version, self.findings = version, findings

    async def scan(self, ctx):
        ctx.register_component("integracao", "minha", versao=self.version)
        return list(self.findings)


async def test_engine_adds_chain_and_capabilities_metadata(paths, storage, masker):
    result = await _engine(paths, storage, masker, Options(),
                           [Scanner("1.0", [_f("minha", SECRETS), _f("minha", URL, 2)])]).run()
    chain = next(f for f in result.findings if f.category == "cadeia")
    assert chain.rule_id == "auditor.cadeia.segredos-e-rede" and not chain.suppressed
    meta = {c.name: c.metadata for c in result.components}
    assert meta["minha"]["capacidades"] == ["rede", "segredos"]
    html = render_html(result, status={}, history=[], csrf_token="t", lang="en")
    assert 'class="cap-badge cap-segredos"' in html and "reads secrets or tokens" in html
    # Rodar de novo não duplica a cadeia (é recalculada), e ignorar as peças não esconde a cadeia.
    opts = Options(allowlist=(AllowlistEntry(component="minha", rule="auditor.py.*", reason="revisado"),))
    again = await _engine(paths, storage, masker, opts,
                          [Scanner("1.0", [_f("minha", SECRETS), _f("minha", URL, 2)])]).run()
    chains = [f for f in again.findings if f.category == "cadeia"]
    assert len(chains) == 1 and not chains[0].suppressed and not chains[0].is_new


async def test_new_capability_in_update(paths, storage, masker):
    async def run(version, findings):
        return await _engine(paths, storage, masker, Options(), [Scanner(version, findings)]).run()

    def change(result):
        return [f for f in result.findings if f.rule_id == "auditor.capacidade-nova"]

    assert change(await run("1.0", [_f("minha", URL)])) == []           # primeira vez: só guarda o perfil
    assert change(await run("1.0", [_f("minha", URL), _f("minha", SECRETS, 2)])) == []  # mesma versão: sem alerta
    r = await run("1.1", [_f("minha", URL), _f("minha", SECRETS, 2), _f("minha", SHELL, 3)])
    (alert,) = change(r)
    assert alert.severity is Severity.HIGH and "executa comandos" in alert.title and "1.0" in alert.explanation
    assert "segredos" not in alert.title  # já existia na 1.0 (mesmo surgindo depois): não é novidade da 1.1
    # Continua enquanto a versão não muda; some quando a próxima atualização não traz nada novo.
    assert len(change(await run("1.1", [_f("minha", URL), _f("minha", SECRETS, 2), _f("minha", SHELL, 3)]))) == 1
    assert change(await run("1.2", [_f("minha", URL), _f("minha", SECRETS, 2), _f("minha", SHELL, 3)])) == []


async def test_failed_code_analysis_does_not_become_the_baseline(paths, storage, masker):
    # 26/11: o Semgrep falhou, a varredura gravou "nenhuma capacidade" para a versão antiga e, na atualização
    # seguinte, tudo pareceu capacidade nova.
    from auditor.scanners.static import _semgrep_failed

    async def run(version, findings):
        return await _engine(paths, storage, masker, Options(), [Scanner(version, findings)]).run()

    def change(result):
        return [f for f in result.findings if f.rule_id == "auditor.capacidade-nova"]

    full = [_f("minha", URL), _f("minha", SHELL, 3)]
    assert change(await run("1.0", full)) == []
    assert change(await run("1.0", [_semgrep_failed(RuntimeError("morto"))])) == []  # análise falhou
    assert change(await run("1.1", full)) == []  # comparado com a 1.0 boa: nada novo


def test_chain_and_cve_identity_ignore_the_evidence_list():
    # A lista de evidências (cadeias) e a de CVEs (Trivy) mudam sozinhas; o achado tem de continuar o mesmo.
    from auditor.scanners.addon_image import findings_from_trivy

    from .test_fase2 import _info
    a = build_chains([_f("minha", SECRETS), _f("minha", URL, 2)])
    b = build_chains([_f("minha", SECRETS), _f("minha", URL, 7), _f("minha", URL, 9)])
    assert [c.fingerprint for c in a] == [c.fingerprint for c in b] and a[0].snippet != b[0].snippet

    def cves(n):
        return {"Results": [{"Vulnerabilities": [
            {"VulnerabilityID": f"CVE-2026-{i}", "PkgName": "x", "InstalledVersion": "1", "FixedVersion": "2",
             "Severity": "HIGH"} for i in range(n)]}]}
    (one,), _ = findings_from_trivy(_info(), "img:1", cves(370))
    (two,), _ = findings_from_trivy(_info(), "img:1", cves(369))
    (other,), _ = findings_from_trivy(_info(), "img:2", cves(369))
    assert one.fingerprint == two.fingerprint != other.fingerprint


def _incomplete(component):
    return make_finding(component=component, rule_id="auditor.analise-incompleta", severity=Severity.INFO,
                        file=f"custom_components/{component}/card.js", snippet=None,
                        extra={"fingerprint_key": "incompleta", "chave_estavel": True, "erro": "Syntax error"})


async def test_new_capability_after_partially_analysed_version_is_medium(paths, storage, masker):
    # 08/12: a v4.09 de um card era ofuscada (o Semgrep deu "Syntax error" e não viu o new Function); a
    # v2026.12.1, legível, apareceu como "capacidade nova" Alta sem o card ter passado a fazer nada novo.
    async def run(version, findings):
        return await _engine(paths, storage, masker, Options(), [Scanner(version, findings)]).run()

    def change(result):
        return [f for f in result.findings if f.rule_id == "auditor.capacidade-nova"]

    assert change(await run("4.09", [_f("minha", URL), _incomplete("minha")])) == []
    (alert,) = change(await run("2026.12.1", [_f("minha", URL), _f("minha", EVAL, 2)]))
    assert alert.severity is Severity.MEDIUM
    assert "não foi analisada por inteiro" in alert.explanation and "not fully analysed" in alert.en["explanation"]
    (again,) = change(await run("2026.12.1", [_f("minha", URL), _f("minha", EVAL, 2)]))
    assert again.severity is Severity.MEDIUM and again.fingerprint == alert.fingerprint
    # Versão anterior analisada por inteiro: continua Alta.
    (high,) = change(await run("2027.1", [_f("minha", URL), _f("minha", EVAL, 2), _f("minha", SHELL, 3)]))
    assert high.severity is Severity.HIGH and "por inteiro" not in high.explanation


async def test_pending_alert_from_before_the_upgrade_looks_at_old_reports(paths, storage, masker):
    # Perfis gravados antes da 0.37.1 não sabem se a versão anterior foi analisada só em parte: procura uma vez
    # nos relatórios guardados.
    async def run(version, findings):
        return await _engine(paths, storage, masker, Options(), [Scanner(version, findings)]).run()

    await run("4.09", [_f("minha", URL), _incomplete("minha")])
    await run("2026.12.1", [_f("minha", URL), _f("minha", EVAL, 2)])
    with storage._conn() as conn:
        conn.execute("UPDATE capabilities SET partial = NULL, previous_partial = NULL")
    (alert,) = [f for f in (await run("2026.12.1", [_f("minha", URL), _f("minha", EVAL, 2)])).findings
                if f.rule_id == "auditor.capacidade-nova"]
    assert alert.severity is Severity.MEDIUM
    assert storage.capability_row("integracao", "minha")["previous_partial"] is True
    assert storage.was_partial("integracao", "minha", "1.0") is None  # versão sem relatório

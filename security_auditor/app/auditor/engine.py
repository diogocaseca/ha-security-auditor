"""Orquestração de uma varredura completa."""

from __future__ import annotations

import asyncio
import logging
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .allowlist import apply_allowlist
from .capabilities import (
    CHANGE_RULE,
    DERIVED,
    INCOMPLETE_RULE,
    build_chains,
    cap_test_files,
    capability_changes,
    profile,
)
from .config import Options, Paths
from .diff import compare
from .masking import Masker
from .models import Finding, ScanResult, Severity
from .net import SafeHttpClient
from .resources import guard_from_options, profile_from_options
from .scanners.base import ScanContext, Scanner
from .scanners.static import _TEXT_NOTE, analysis_key
from .scheduler import USER_CANCEL
from .scoring import summarize
from .storage import Storage, component_key, finding_key
from .supervisor import SupervisorClient

_LOGGER = logging.getLogger(__name__)

_MAX_SNIPPET = 600
# Achados da antiga verificação de DNS (até a 0.34): saem do relatório na próxima varredura parcial.
OLD_DNS_KEY = ("rede", "dns")


def new_scan_id(now: datetime | None = None) -> str:
    now = now or datetime.now(UTC)
    return now.strftime("%Y%m%dT%H%M%S%fZ")


def utcnow_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class ScanEngine:
    def __init__(
        self,
        *,
        paths: Paths,
        options: Options,
        storage: Storage,
        masker: Masker,
        http: SafeHttpClient,
        supervisor: SupervisorClient | None,
        scanners: list[Scanner],
    ) -> None:
        self.paths = paths
        self.options = options
        self.storage = storage
        self.masker = masker
        self.http = http
        self.supervisor = supervisor
        self.scanners = scanners
        self.progress: dict[str, str] = {}

    async def run(self, changes: list[dict[str, str]] | None = None) -> ScanResult:
        """Varredura completa ou, com ``changes``, só dos componentes instalados/atualizados/removidos.

        ``changes``: [{"tipo", "nome", "mudanca": novo|atualizado|removido}]. A parcial junta o
        resultado ao relatório completo mais recente; sem relatório anterior, vira completa.
        """
        scan_id = new_scan_id()
        result = ScanResult(scan_id=scan_id, started_at=utcnow_iso(), version=__version__,
                            details={"modos": sorted(self.options.execution_modes)})
        base: ScanResult | None = None
        if changes is not None:
            base = await asyncio.to_thread(self.storage.load_latest)
            if base is None:
                _LOGGER.info("Sem relatório anterior: a varredura de instalação vira uma varredura completa")
                changes = None
        only = None
        if changes is not None:
            result.kind = "parcial"
            result.targets = [dict(c) for c in changes]
            only = frozenset((c["tipo"], c["nome"]) for c in changes if c.get("mudanca") != "removido")
        workdir = Path(tempfile.mkdtemp(prefix=f"auditor-{scan_id}-"))
        ctx = ScanContext(
            paths=self.paths,
            options=self.options,
            http=self.http,
            supervisor=self.supervisor,
            storage=self.storage,
            masker=self.masker,
            workdir=workdir,
            scan_id=scan_id,
            progress=self.progress,
            guard=guard_from_options(self.options),
            ignore_entries=self.options.allowlist + tuple(self.storage.ignore_entries()),
            profile=profile_from_options(self.options),
            only=only,
            details=result.details,
        )
        if only is None:
            _LOGGER.info("Varredura %s iniciada (%d scanners)", scan_id, len(self.scanners))
        else:
            _LOGGER.info("Varredura %s de instalação/atualização iniciada: %s", scan_id,
                         ", ".join(f"{c['nome']} ({c['mudanca']})" for c in changes or []))
        try:
            for scanner in self.scanners:
                ctx.set_progress(scanner.name)
                try:
                    with ctx.step(scanner.name):
                        found = await scanner.scan(ctx)
                    result.findings.extend(found)
                    _LOGGER.info("Scanner %s: %d achados", scanner.name, len(found))
                except asyncio.CancelledError:
                    raise
                except Exception as err:  # noqa: BLE001 - um scanner com erro não derruba os outros
                    message = self.masker.mask(f"{scanner.name}: {type(err).__name__}: {err}")
                    result.errors.append(message or scanner.name)
                    _LOGGER.exception("Scanner %s falhou", scanner.name)
            rules = analysis_key(self.paths.rules_dir)
            # Versão das regras que gerou cada achado desta rodada (antes de juntar os que vêm da base).
            for f in result.findings:
                f.extra.setdefault(RULES_VERSION, __version__)
                if "semgrep" in f.extra.get("sources", [f.source]):
                    f.extra.setdefault(RULES_KEY, rules)
            if base is not None:
                changed = {(t["tipo"], t["nome"]) for t in result.targets} | {OLD_DNS_KEY}
                self._carry_over(result, ctx, base, changed)
            self._finalize(result, ctx)
            result.status = "concluida"
        except asyncio.CancelledError as err:
            if err.args and err.args[0] == USER_CANCEL:
                # Pedido do usuário: o cancelamento termina aqui e o parcial fica salvo.
                result.status = "cancelada"
                result.errors.append("Varredura cancelada pelo usuário")
                _LOGGER.info("Varredura %s cancelada pelo usuário", scan_id)
                task = asyncio.current_task()
                if task is not None:
                    task.uncancel()
            else:
                result.status = "falhou"
                result.errors.append("Varredura cancelada")
                raise
        except Exception as err:  # noqa: BLE001
            result.status = "falhou"
            result.errors.append(self.masker.mask(f"{type(err).__name__}: {err}") or "erro")
            _LOGGER.exception("Varredura %s falhou", scan_id)
        finally:
            result.finished_at = utcnow_iso()
            self.progress.clear()
            shutil.rmtree(workdir, ignore_errors=True)
            self._sanitize(result)
            await asyncio.to_thread(self._persist, result)
        _LOGGER.info(
            "Varredura %s %s: %s, %d novos, %d erros",
            scan_id,
            result.status,
            result.counts(),
            result.new_count,
            len(result.errors),
        )
        return result

    def _sanitize(self, result: ScanResult) -> None:
        """Mascara segredos em todos os textos do resultado. Idempotente.

        Roda SEMPRE antes de salvar, inclusive em varreduras canceladas (ex.:
        atualização do add-on) ou que falharam no meio: um relatório parcial
        nunca pode conter segredos.
        """
        for f in result.findings:
            f.snippet = _truncate(self.masker.mask(f.snippet))
            f.explanation = self.masker.mask(f.explanation) or ""
            f.title = self.masker.mask(f.title) or ""
            f.recommendation = self.masker.mask(f.recommendation) or ""
            if f.en:
                f.en = {k: (_truncate(self.masker.mask(str(v))) if k == "snippet" else self.masker.mask(str(v))) or ""
                        for k, v in f.en.items() if k in ("title", "explanation", "recommendation", "snippet")}
            if f.file:
                f.file = self.masker.mask(f.file)
        result.errors = [self.masker.mask(e) or "" for e in result.errors]
        result.resolved = [
            {k: (self.masker.mask(v) if isinstance(v, str) else v) for k, v in r.items()} for r in result.resolved
        ]

    @staticmethod
    def _carry_over(result: ScanResult, ctx: ScanContext, base: ScanResult, changed: set[tuple[str, str]]) -> None:
        """Parcial: o resto do relatório vem da última varredura completa (achados e componentes).

        Componentes em ``changed`` (que mudaram ou foram removidos) saem da base e ficam só com o resultado
        novo.
        """
        for c in base.components:
            if (c.component_type, c.name) not in changed:
                ctx.components.setdefault((c.component_type, c.name), dict(c.metadata))
        # Pastas em www/ que passaram a ser de um componente varrido agora (ex.: www/ha-tracker da integração
        # ha_tracker): os achados antigos delas, ainda no componente "www", saem para não duplicar.
        inv = ctx._inventory
        moved = tuple(f"{inv.rel(d)}/" for c in inv.components for d in c.extra_dirs) if inv is not None else ()
        kept = [f for f in base.findings if (f.component_type, f.component) not in changed
                and not (f.component == "www" and (f.file or "").startswith(moved))]
        for f in kept:
            f.is_new = False
        result.findings.extend(kept)

    def _finalize(self, result: ScanResult, ctx: ScanContext) -> None:
        self._keep_unfinished(result, ctx)
        # Antes de agrupar por componente: depois, o achado agrupado só traz o tipo de erro de um dos arquivos.
        unfinished = {(f.component_type, f.component, f.file) for f in result.findings
                      if f.rule_id == INCOMPLETE_RULE and f.file
                      and (f.extra.get("erro") in RULE_NOT_RUN or f.extra.get("cego"))}
        result.findings = _group_repeats(_dedupe(result.findings))
        _note_official(result.findings, ctx.official_files)
        _raise_unread(result.findings, ctx.official_files)
        cap_test_files(result.findings)
        # Antes da comparação: a identidade de cada achado usa o trecho já mascarado.
        self._sanitize(result)
        # Cadeias e capacidade nova são recalculadas a cada varredura (inclusive sobre o que veio da base).
        result.findings = [f for f in result.findings if f.category not in DERIVED and f.rule_id != CHANGE_RULE]
        result.findings += build_chains(result.findings)
        prof = profile(result.findings)
        for (ctype, name), caps in prof.items():
            ctx.components.setdefault((ctype, name), {})["capacidades"] = sorted(caps)
        for meta in ctx.components.values():
            meta.setdefault("capacidades", [])
        provisional = summarize(result.findings, ctx.components)
        only = {(t["tipo"], t["nome"]) for t in result.targets} if result.kind == "parcial" else None
        result.findings += capability_changes(result.findings, provisional, self.storage, result.started_at,
                                              reliable=_code_analysis_ran(result), only=only)
        self._sanitize(result)
        apply_allowlist(result.findings, self.options.allowlist + tuple(self.storage.ignore_entries()))
        compare(result, self.storage.load_latest(), unfinished)
        result.components = summarize(result.findings, ctx.components)
        self._discovery_dates(result)

    def _keep_unfinished(self, result: ScanResult, ctx: ScanContext) -> None:
        """Arquivo que o Semgrep não terminou nesta rodada, num componente que não mudou: os achados anteriores
        do Semgrep nele continuam.

        Em arquivos grandes, qual regra estoura o tempo varia com a carga da máquina. Sem isso, um achado (e a
        cadeia que ele formava) aparecia como resolvido numa rodada e novo na seguinte, sem o código ter mudado.
        """
        unfinished = {(f.component_type, f.component, f.file) for f in result.findings
                      if f.rule_id == INCOMPLETE_RULE and f.file}
        if not unfinished:
            return
        previous = self.storage.load_latest()
        if previous is None:
            return
        before = {(c.component_type, c.name): c.metadata.get("impressao") for c in previous.components}
        current = {f.fingerprint for f in result.findings}
        rules = analysis_key(self.paths.rules_dir)
        kept = 0
        for old in previous.findings:
            key = (old.component_type, old.component)
            now = (ctx.components.get(key) or {}).get("impressao")
            # Só o que as mesmas regras acharam: depois de uma atualização do auditor, um achado que a regra nova
            # não dá mais (falso positivo corrigido) sai, mesmo num arquivo que o Semgrep nunca termina.
            if ((old.component_type, old.component, old.file) not in unfinished or old.rule_id == INCOMPLETE_RULE
                    or _rules_of(old) != rules
                    # A busca por texto roda de novo a cada varredura: se não achou agora, não é por falta de tempo.
                    or old.extra.get("texto") or _TEXT_NOTE[0] in old.explanation  # a 0.42.0 não gravava a marca
                    or "semgrep" not in old.extra.get("sources", [old.source]) or old.category in DERIVED
                    or not now or now != before.get(key) or old.fingerprint in current):
                continue
            f = Finding.from_dict(old.to_dict())
            f.suppressed, f.suppression_reason, f.suppressed_by, f.is_new = False, None, None, False
            f.extra["varredura_anterior"] = previous.scan_id
            f.explanation = _with_note(f.explanation, _KEPT_NOTE[0])
            if f.en and f.en.get("explanation"):
                f.en["explanation"] = _with_note(f.en["explanation"], _KEPT_NOTE[1])
            result.findings.append(f)
            current.add(f.fingerprint)
            kept += 1
        if kept:
            _LOGGER.info("%d achado(s) mantidos da varredura anterior em arquivos que o Semgrep não terminou", kept)

    def _discovery_dates(self, result: ScanResult) -> None:
        """Data de descoberta de cada componente e achado; os mais novos ficam no topo."""
        ckeys = {id(c): component_key(c.component_type, c.name) for c in result.components}
        fkeys = {id(f): finding_key(f.fingerprint) for f in result.findings}
        seen = self.storage.discovered([*ckeys.values(), *fkeys.values()], result.started_at)
        for c in result.components:
            c.first_seen = seen.get(ckeys[id(c)], result.started_at)
        for f in result.findings:
            f.first_seen = seen.get(fkeys[id(f)], result.started_at)
        # Ordem atual como desempate; depois a data, da mais nova para a mais antiga (sort estável).
        result.findings.sort(key=lambda f: (-int(f.severity), not f.is_new, f.component, f.file or "", f.line or 0))
        result.findings.sort(key=lambda f: f.first_seen or "", reverse=True)
        result.components.sort(key=lambda c: c.first_seen or "", reverse=True)

    def _persist(self, result: ScanResult) -> None:
        try:
            self.storage.save_scan(result)
            self.storage.prune(self.options.report_retention)
        except OSError:
            _LOGGER.exception("Não foi possível salvar o relatório %s", result.scan_id)


def _with_note(text: str, note: str) -> str:
    """``text`` com ``note`` uma vez só no fim (um achado mantido por várias rodadas já vem com ela)."""
    return f"{' '.join(text.replace(note, '').split())} {note}".strip()


def _truncate(text: str | None) -> str | None:
    if text and len(text) > _MAX_SNIPPET:
        return text[:_MAX_SNIPPET] + " …"
    return text


_MAX_LISTED = 20
_KEPT_NOTE = (("(Achado da varredura anterior: nesta rodada o Semgrep não terminou este arquivo, que não mudou "
               "desde então.)"),
              ("(Finding from the previous scan: this time Semgrep did not finish this file, which has not changed "
               "since.)"))


# Erros do Semgrep em que uma regra (ou todas) não rodou no arquivo. Os outros em que ele não viu nada (erro de sintaxe
# no arquivo inteiro) vêm marcados com ``cego``; em "PartialParsing" as regras rodam.
RULE_NOT_RUN = frozenset({"Timeout", "Tempo esgotado", "Out of memory", "Falha do Semgrep"})
RULES_VERSION = "versao_regras"  # em extra: versão do auditor que gerou o achado
RULES_KEY = "regras"  # em extra: ``analysis_key`` das regras que geraram o achado
# Antes da 0.40.8 só a versão era guardada. Estas usaram todas as mesmas regras, o mesmo Semgrep e o mesmo
# tratamento; quando as regras mudarem, a chave abaixo deixa de ser a atual e isto para de valer sozinho.
_SAME_RULES_VERSIONS = frozenset({"0.38.1", "0.39.0", "0.40.0", "0.40.1", "0.40.2", "0.40.3", "0.40.4", "0.40.5",
                                  "0.40.6", "0.40.7"})
_SAME_RULES_KEY = "2c64ca073e2413747b18788e8075d25c619212ecf6b56fdb1dd88bc6467d064c:1"


def _rules_of(f: Finding) -> str | None:
    if key := f.extra.get(RULES_KEY):
        return str(key)
    return _SAME_RULES_KEY if f.extra.get(RULES_VERSION) in _SAME_RULES_VERSIONS else None



_OFFICIAL_NOTE = ((" Arquivo igual ao publicado pelo autor na release oficial (conferido pela verificação de "
                  "integridade): não é uma alteração local."),
                  (" The file is identical to the one the author published in the official release (checked by the "
                  "integrity verification): it is not a local change."))
_OFFICIAL_SOME = ((" Destes arquivos, {n} são iguais aos da release oficial (conferido pela verificação de integridade);"
                  " os outros: {outros}."),
                  (" Of these files, {n} are identical to the official release (checked by the integrity "
                  "verification); the others: {outros}."))


def _note_official(findings: list[Finding], official: set[str]) -> None:
    """Análise incompleta de arquivo igual ao da release oficial: diz isso, para separar o que merece revisão.

    Não esconde nada nem muda o nível; um arquivo diferente da release e sem análise completa é o que mais
    merece atenção.
    """
    if not official:
        return
    for f in findings:
        if f.rule_id != INCOMPLETE_RULE:
            continue
        files = [x for x in (f.extra.get("arquivos") or [f.file]) if x]
        same = [x for x in files if x in official]
        if not same or "release oficial (conferido" in f.explanation:
            continue
        f.extra["iguais_release"] = len(same)
        if len(same) == len(files):
            pt, en = _OFFICIAL_NOTE
        else:
            outros = ", ".join(x.rsplit("/", 1)[-1] for x in files if x not in official)
            pt, en = (s.format(n=len(same), outros=outros) for s in _OFFICIAL_SOME)
        f.explanation = f"{f.explanation}{pt}"
        if f.en and f.en.get("explanation"):
            f.en["explanation"] = f"{f.en['explanation']}{en}"


_UNREAD_NOTE = ((" Este arquivo também não foi confirmado como igual ao da release oficial do autor, por isso o nível "
                 "Médio."),
                (" This file was also not confirmed as identical to the author's official release, hence the Medium "
                 "level."))


def _raise_unread(findings: list[Finding], official: set[str]) -> None:
    """Arquivo que o Semgrep não leu e que a integridade não confirmou: ninguém respondeu por ele, sobe para Médio.

    Sem nenhum arquivo confirmado (integridade não rodou ou sem internet), não dá para distinguir: fica como está.
    """
    if not official:
        return
    for f in findings:
        if f.rule_id != INCOMPLETE_RULE or not f.extra.get("cego") or f.severity >= Severity.MEDIUM:
            continue
        files = [x for x in (f.extra.get("arquivos") or [f.file]) if x]
        if f.extra.get("iguais_release", 0) >= len(files):
            continue
        f.severity = Severity.MEDIUM
        f.explanation += _UNREAD_NOTE[0]
        if f.en and f.en.get("explanation"):
            f.en["explanation"] += _UNREAD_NOTE[1]


def _group_repeats(findings: list[Finding]) -> list[Finding]:
    """Junta as repetições da mesma regra no mesmo arquivo (e a análise incompleta por componente).

    Fica o achado de maior nível (empate: a primeira linha); as outras ocorrências vão para
    ``extra["ocorrencias"]`` e ``extra["linhas"]`` (ou ``extra["arquivos"]``), fora do trecho: assim a
    identidade do achado não muda quando a contagem muda.
    """
    groups: dict[tuple, list[Finding]] = {}
    order: list[tuple] = []
    out: list[Finding] = []
    for f in findings:
        if f.rule_id == "auditor.analise-incompleta":
            key = ("incompleta", f.component_type, f.component, bool(f.extra.get("cego")))
        elif f.file and f.line is not None:
            key = ("linha", f.component_type, f.component, f.file, f.rule_id)
        else:
            out.append(f)
            continue
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)
    for key in order:
        items = groups[key]
        if len(items) == 1:
            out.append(items[0])
            continue
        items.sort(key=lambda f: (f.file or "", f.line or 0))
        best = max(items, key=lambda f: int(f.severity))
        best.extra["ocorrencias"] = len(items)
        if key[0] == "incompleta":
            best.extra["arquivos"] = [f.file for f in items if f.file][:_MAX_LISTED]
        else:
            best.extra["linhas"] = sorted({f.line for f in items if f.line})[:_MAX_LISTED]
        out.append(best)
    return out


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Mescla achados iguais vindos de ferramentas diferentes (ex.: Bandit e Semgrep).

    Chave: componente, arquivo, linha e categoria. Fica o de maior
    severidade; as fontes são registradas em ``extra["sources"]``.
    """
    best: dict[tuple, Finding] = {}
    order: list[tuple] = []
    for f in findings:
        if f.file is None or f.line is None:
            key = ("fp", f.fingerprint)
        else:
            key = (f.component_type, f.component, f.file, f.line, f.category)
        current = best.get(key)
        if current is None:
            f.extra.setdefault("sources", [f.source])
            best[key] = f
            order.append(key)
            continue
        sources = sorted(set(current.extra.get("sources", [current.source])) | {f.source})
        if f.severity > current.severity:
            f.extra["sources"] = sources
            best[key] = f
        else:
            current.extra["sources"] = sources
    return [best[k] for k in order]


def _code_analysis_ran(result: ScanResult) -> bool:
    """A análise de código (Semgrep/Bandit) rodou por inteiro: sem erro da etapa, sem falha do Semgrep e sem a
    etapa adiada. Só então o perfil de capacidades da varredura serve de base para comparar atualizações."""
    if any(e.startswith("analise_estatica") for e in result.errors):
        return False
    return not any(f.rule_id == "auditor.semgrep-falhou"
                   or (f.rule_id == "auditor.etapa-adiada" and "estática" in f.title) for f in result.findings)

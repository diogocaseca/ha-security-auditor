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
from .capabilities import CHANGE_RULE, DERIVED, build_chains, cap_test_files, capability_changes, profile
from .config import Options, Paths
from .diff import compare
from .masking import Masker
from .models import Finding, ScanResult
from .net import SafeHttpClient
from .resources import guard_from_options, profile_from_options
from .scanners.base import ScanContext, Scanner
from .scheduler import USER_CANCEL
from .scoring import summarize
from .storage import Storage, component_key, finding_key
from .supervisor import SupervisorClient

_LOGGER = logging.getLogger(__name__)

_MAX_SNIPPET = 600
KIND_DNS = "dns"  # verificação só de DNS (intervalo_dns_minutos)
DNS_KEY = ("rede", "dns")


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

    async def run_dns(self) -> ScanResult | None:
        """Só a etapa de DNS, juntando o resultado ao relatório mais recente.

        Sem relatório anterior devolve None (a primeira varredura completa já inclui o DNS).
        """
        base = await asyncio.to_thread(self.storage.load_latest)
        if base is None:
            _LOGGER.info("Verificação de DNS adiada: ainda não há relatório completo")
            return None
        return await self.run(dns_base=base)

    async def dns_peek(self) -> list[Finding] | None:
        """Vigia de DNS: os achados de DNS que a verificação daria agora e ainda não estão no relatório.

        Não grava relatório nem histórico: só busca as consultas novas (cache local) e roda a mesma análise. None
        = ainda não há relatório (a primeira varredura completa traz o DNS) ou o DNS não está configurado.
        """
        scanner = next((s for s in self.scanners if s.name == "dns" and hasattr(s, "peek")), None)
        if scanner is None or not self.options.dns_servers:
            return None
        base = await asyncio.to_thread(self.storage.load_latest)
        if base is None:
            return None
        workdir = Path(tempfile.mkdtemp(prefix="auditor-vigia-dns-"))
        try:
            ctx = ScanContext(
                paths=self.paths, options=self.options, http=self.http, supervisor=self.supervisor,
                storage=self.storage, masker=self.masker, workdir=workdir, scan_id="vigia-dns", progress={},
                guard=guard_from_options(self.options),
                ignore_entries=self.options.allowlist + tuple(self.storage.ignore_entries()),
                profile=profile_from_options(self.options), only=frozenset({DNS_KEY}),
            )
            found = await scanner.peek(ctx)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        probe = ScanResult(scan_id="vigia-dns", started_at=utcnow_iso(), version=__version__, findings=found)
        self._sanitize(probe)
        apply_allowlist(probe.findings, self.options.allowlist + tuple(self.storage.ignore_entries()))
        known = {f.fingerprint for f in base.findings if (f.component_type, f.component) == DNS_KEY}
        return [f for f in probe.findings if not f.suppressed and f.fingerprint not in known]

    async def run(self, changes: list[dict[str, str]] | None = None, *,
                  dns_base: ScanResult | None = None) -> ScanResult:
        """Varredura completa ou, com ``changes``, só dos componentes instalados/atualizados/removidos.

        ``changes``: [{"tipo", "nome", "mudanca": novo|atualizado|removido}]. A parcial junta o
        resultado ao relatório completo mais recente; sem relatório anterior, vira completa.
        ``dns_base`` (via ``run_dns``): só o DNS, juntando o resto deste relatório.
        """
        scan_id = new_scan_id()
        result = ScanResult(scan_id=scan_id, started_at=utcnow_iso(), version=__version__)
        base: ScanResult | None = dns_base
        if changes is not None:
            base = await asyncio.to_thread(self.storage.load_latest)
            if base is None:
                _LOGGER.info("Sem relatório anterior: a varredura de instalação vira uma varredura completa")
                changes = None
        only = None
        replaced: str | None = None
        scanners = self.scanners
        if dns_base is not None:
            result.kind = KIND_DNS
            only = frozenset({DNS_KEY})
            scanners = [s for s in self.scanners if s.name == "dns"]
            # Verificações de DNS seguidas viram uma entrada só no histórico (a mais recente):
            # assim elas não empurram as varreduras completas para fora da retenção.
            replaced = dns_base.scan_id if dns_base.kind == KIND_DNS else None
        elif changes is not None:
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
        )
        if only is None:
            _LOGGER.info("Varredura %s iniciada (%d scanners)", scan_id, len(self.scanners))
        elif dns_base is not None:
            _LOGGER.info("Verificação de DNS %s iniciada", scan_id)
        else:
            _LOGGER.info("Varredura %s de instalação/atualização iniciada: %s", scan_id,
                         ", ".join(f"{c['nome']} ({c['mudanca']})" for c in changes or []))
        try:
            for scanner in scanners:
                ctx.set_progress(scanner.name)
                try:
                    found = await scanner.scan(ctx)
                    result.findings.extend(found)
                    _LOGGER.info("Scanner %s: %d achados", scanner.name, len(found))
                except asyncio.CancelledError:
                    raise
                except Exception as err:  # noqa: BLE001 - um scanner com erro não derruba os outros
                    message = self.masker.mask(f"{scanner.name}: {type(err).__name__}: {err}")
                    result.errors.append(message or scanner.name)
                    _LOGGER.exception("Scanner %s falhou", scanner.name)
            if base is not None:
                changed = {DNS_KEY} if dns_base is not None else {(t["tipo"], t["nome"]) for t in result.targets}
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
            await asyncio.to_thread(self._persist, result, replaced if result.status == "concluida" else None)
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

        Componentes em ``changed`` (que mudaram, foram removidos ou, na verificação de DNS, o
        próprio DNS) saem da base e ficam só com o resultado novo.
        """
        for c in base.components:
            if (c.component_type, c.name) not in changed:
                ctx.components.setdefault((c.component_type, c.name), dict(c.metadata))
        kept = [f for f in base.findings if (f.component_type, f.component) not in changed]
        for f in kept:
            f.is_new = False
        result.findings.extend(kept)

    def _finalize(self, result: ScanResult, ctx: ScanContext) -> None:
        result.findings = _group_repeats(_dedupe(result.findings))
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
        only = (set() if result.kind == KIND_DNS else {(t["tipo"], t["nome"]) for t in result.targets}
                if result.kind == "parcial" else None)
        result.findings += capability_changes(result.findings, provisional, self.storage, result.started_at,
                                              reliable=_code_analysis_ran(result), only=only)
        self._sanitize(result)
        apply_allowlist(result.findings, self.options.allowlist + tuple(self.storage.ignore_entries()))
        compare(result, self.storage.load_latest())
        result.components = summarize(result.findings, ctx.components)
        self._discovery_dates(result)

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

    def _persist(self, result: ScanResult, replaces: str | None = None) -> None:
        try:
            self.storage.save_scan(result)
            if replaces and replaces != result.scan_id:
                self.storage.delete_scan(replaces)
            self.storage.prune(self.options.report_retention)
        except OSError:
            _LOGGER.exception("Não foi possível salvar o relatório %s", result.scan_id)


def _truncate(text: str | None) -> str | None:
    if text and len(text) > _MAX_SNIPPET:
        return text[:_MAX_SNIPPET] + " …"
    return text


_MAX_LISTED = 20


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
            key = ("incompleta", f.component_type, f.component)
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

"""Aplicação das exceções: allowlist das configurações e lista de ignorados da interface."""

from __future__ import annotations

from fnmatch import fnmatchcase

from .config import AllowlistEntry
from .models import Finding, ScanResult
from .scoring import summarize


def _match(pattern: str, value: str | None) -> bool:
    if pattern in ("", "*"):
        return True
    return value is not None and fnmatchcase(value, pattern)


def entry_matches(entry: AllowlistEntry, finding: Finding) -> bool:
    if entry.fingerprint and entry.fingerprint not in finding.fingerprints:
        return False
    if entry.fingerprints and not entry.fingerprints & finding.fingerprints:
        return False
    if entry.severities and finding.severity.key not in entry.severities:
        return False
    if not _match(entry.component, finding.component):
        return False
    if not _match(entry.rule, finding.rule_id):
        return False
    return entry.path is None or _match(entry.path, finding.file)


def apply_allowlist(findings: list[Finding], entries: tuple[AllowlistEntry, ...]) -> int:
    """Marca como suprimidos os achados cobertos por alguma exceção.

    Achados suprimidos continuam no relatório; só deixam de contar nos
    totais, sensores e pontuação. Retorna quantos foram suprimidos.
    """
    suppressed = 0
    for finding in findings:
        for entry in entries:
            if entry_matches(entry, finding):
                finding.suppressed = True
                finding.suppression_reason = describe(entry)
                finding.suppressed_by = entry.entry_id
                suppressed += 1
                break
    return suppressed


def skips_whole_component(entry: AllowlistEntry) -> bool:
    """Item "Não analisar": o componente deixa de ser varrido (decisão explícita do usuário).

    Ignorar todas as regras em todos os níveis só esconde os achados; o componente continua
    sendo analisado. Um curinga sozinho ("*", "?") nunca pula nada.
    """
    pattern = entry.component.strip()
    return entry.skip and bool(pattern) and not set(pattern) <= {"*", "?"}


def skip_entry_for(name: str, entries: tuple[AllowlistEntry, ...]) -> AllowlistEntry | None:
    """Item da lista que faz o componente ``name`` ser pulado na varredura, se houver."""
    for entry in entries:
        if skips_whole_component(entry) and fnmatchcase(name, entry.component.strip()):
            return entry
    return None


def describe(entry: AllowlistEntry) -> str:
    origin = "lista de ignorados" if entry.entry_id is not None else "allowlist das configurações"
    return f"{entry.reason or 'sem motivo informado'} ({origin})"


def reapply(result: ScanResult, entries: tuple[AllowlistEntry, ...]) -> None:
    """Refaz as supressões de um relatório já salvo (após incluir/remover da lista).

    Recalcula as contagens e notas dos componentes, preservando os metadados.
    """
    for finding in result.findings:
        finding.suppressed = False
        finding.suppression_reason = None
        finding.suppressed_by = None
    apply_allowlist(result.findings, entries)
    known = {(c.component_type, c.name): c.metadata for c in result.components}
    first_seen = {(c.component_type, c.name): c.first_seen for c in result.components}
    order = [(c.component_type, c.name) for c in result.components]
    result.components = summarize(result.findings, known)
    # Mantém a data de descoberta e a ordem (mais novos no topo), que o summarize não conhece.
    for c in result.components:
        c.first_seen = first_seen.get((c.component_type, c.name))
    rank = {key: i for i, key in enumerate(order)}
    result.components.sort(key=lambda c: rank.get((c.component_type, c.name), len(rank)))

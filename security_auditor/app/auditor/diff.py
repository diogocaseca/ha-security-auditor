"""Comparação com a varredura anterior: o que é novo e o que foi resolvido."""

from __future__ import annotations

from collections.abc import Collection

from .capabilities import CHANGE_RULE, DERIVED, INCOMPLETE_RULE
from .models import ScanResult

# Achados que descrevem eventos de um intervalo ("picos desde a última varredura"), não problemas do componente:
# o da rodada anterior sai porque o intervalo passou, não porque algo foi corrigido. Ficam fora de "Resolvidos".
EVENT_RULES = frozenset({"auditor.addon.pico-trafego-saida"})
PACKAGE_PREFIX = "auditor.pacote."


def compare(current: ScanResult, previous: ScanResult | None,
            unfinished: Collection[tuple[str, str, str]] = ()) -> None:
    """Marca ``is_new`` nos achados e preenche ``current.resolved``.

    Sem varredura anterior, nada é marcado como novo: a primeira varredura
    é a linha de base.

    ``unfinished``: (tipo, componente, arquivo) que o Semgrep não terminou nesta rodada. Um achado do Semgrep que
    sumiu de um deles não foi conferido, então não conta como resolvido; nem a cadeia ou a capacidade nova do
    mesmo componente, que podem ter saído só por falta dele.
    """
    if previous is None:
        current.previous_scan_id = None
        current.resolved = []
        for f in current.findings:
            f.is_new = False
        return

    current.previous_scan_id = previous.scan_id
    prev_fps = {f.fingerprint for f in previous.findings}
    cur_fps = set()
    for f in current.findings:
        fp = f.fingerprint
        cur_fps.add(fp)
        f.is_new = fp not in prev_fps

    gone = [f for f in previous.findings if f.fingerprint not in cur_fps]
    unchecked = {f.fingerprint for f in gone if (f.component_type, f.component, f.file) in unfinished
                 and f.rule_id != INCOMPLETE_RULE and "semgrep" in f.extra.get("sources", [f.source])}
    affected = {(f.component_type, f.component) for f in gone if f.fingerprint in unchecked}
    unchecked |= {f.fingerprint for f in gone if (f.category in DERIVED or f.rule_id == CHANGE_RULE)
                  and (f.component_type, f.component) in affected}

    # O achado de um pacote muda de identidade quando muda o que as regras viram nele (outra versão, ou a análise
    # avançou): continua lá, não foi resolvido.
    packages = {(f.component_type, f.component, f.rule_id, f.file) for f in current.findings
                if f.rule_id.startswith(PACKAGE_PREFIX)}
    unchecked |= {f.fingerprint for f in gone if (f.component_type, f.component, f.rule_id, f.file) in packages}

    current.resolved = [
        {
            "fingerprint": f.fingerprint,
            "component": f.component,
            "component_type": f.component_type,
            "rule_id": f.rule_id,
            "title": f.title,
            "title_en": (f.en or {}).get("title"),
            "severity": f.severity.key,
            "severity_label": f.severity.label,
            "file": f.file,
        }
        for f in gone
        if f.fingerprint not in unchecked and not f.suppressed and f.rule_id not in EVENT_RULES
    ]

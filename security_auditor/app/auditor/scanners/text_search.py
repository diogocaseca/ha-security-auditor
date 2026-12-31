"""Busca por texto nos arquivos de JavaScript que o Semgrep não leu.

O Semgrep precisa entender a sintaxe. Num arquivo com "Syntax error" (ou sem memória para ele) nenhuma regra vê nada,
mesmo que o navegador rode o arquivo normalmente. Aqui os sinais principais são procurados como texto, com os mesmos
ids e textos das regras de ``rules/semgrep/javascript``. É menos preciso (não separa código de comentário e não segue
variáveis), por isso só vale quando o Semgrep não deu conta.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

_LOGGER = logging.getLogger(__name__)

MAX_HITS = 50  # por regra e arquivo

_DECODE = r"(?:(?:window|self|globalThis)\.)?(?:atob|unescape|decodeURIComponent|String\.fromCharCode|Buffer\.from)\("
_RUN = r"(?<![\w$.])(?:(?:window|self|globalThis)\.)?(?:eval|(?:new\s+)?Function|setTimeout|setInterval|document\.write)\(\s*"
# Texto fixo como único argumento; entre crases, só se não tiver ${...}.
_LITERAL = r"""(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\$]|\\.|\$(?!\{))*`)\s*\)"""
_EVAL = re.compile(
    # eval(x), window.eval(x) e (0,eval)(x); ficam de fora o texto fixo, a definição de um método "eval(a){" e
    # "Function(?:" dentro de uma expressão regular (listas de palavras para colorir código).
    r"(?:(?<![\w$.])(?:(?:window|self|globalThis)\.)?eval|\(\s*0\s*,\s*eval\s*\))\("
    r"(?!\?|\s*\)|\s*" + _LITERAL + r"|[\w$,\s]{0,80}\)\s*\{)"
    r"|(?<![\w$.])(?:new\s+)?Function\((?!\?|\s*\)|\s*" + _LITERAL + r"|[\w$,\s]{0,80}\)\s*\{)")
_TOKEN = re.compile(r"""\blocalStorage(?:\.getItem\(\s*["'`]|\[\s*["'`]|\.)hassTokens\b"""
                    r"|\.auth\??\.data\??\.(?:access|refresh)_token\b|\.auth\??\.accessToken\b")
_DECODE_AND_RUN = re.compile(_RUN + _DECODE)
# var = atob(...) ... eval(var): o texto decodificado guardado numa variável e executado logo depois.
_DECODED_VAR = re.compile(r"(?<![\w$.])([\w$]+)\s*=\s*(?:(?:window|self|globalThis)\.)?"
                          r"(?:atob|unescape|String\.fromCharCode)\(")
_VAR_WINDOW = 3000

RULE_DECODE = "auditor.js.ofuscacao-decodifica-e-executa"
RULE_EVAL = "auditor.js.eval-dinamico"
RULE_TOKEN = "auditor.js.acesso-token-ha"


@lru_cache(maxsize=4)
def _rules(rules_dir: Path) -> tuple[dict[str, dict[str, Any]], dict[str, list[re.Pattern[str]]]]:
    """(textos de cada regra, expressões das regras que já são por texto), lidos das regras do Semgrep."""
    metadata: dict[str, dict[str, Any]] = {}
    patterns: dict[str, list[re.Pattern[str]]] = {
        RULE_DECODE: [_DECODE_AND_RUN], RULE_EVAL: [_EVAL], RULE_TOKEN: [_TOKEN]}
    for path in sorted((rules_dir / "semgrep" / "javascript").glob("*.y*ml")):
        for rule in yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]:
            metadata[rule["id"]] = rule.get("metadata") or {}
            found = [rule["pattern-regex"]] if "pattern-regex" in rule else [
                p["pattern-regex"] for p in rule.get("pattern-either") or [] if "pattern-regex" in p]
            if found:
                patterns[rule["id"]] = [re.compile(p) for p in found]
    return metadata, patterns


def _positions(rule: str, regexes: list[re.Pattern[str]], text: str) -> Iterator[tuple[int, int]]:
    for rx in regexes:
        for m in rx.finditer(text):
            yield m.start(), m.end()
    if rule == RULE_DECODE:
        for m in _DECODED_VAR.finditer(text):
            run = re.compile(r"(?<![\w$.])(?:eval|(?:new\s+)?Function)\(\s*" + re.escape(m.group(1)) + r"\s*\)")
            if hit := run.search(text, m.end(), m.end() + _VAR_WINDOW):
                yield hit.start(), hit.end()


def search(path: Path, rules_dir: Path) -> list[dict[str, Any]]:
    """Ocorrências no formato dos resultados do Semgrep, marcadas com ``texto``."""
    try:
        text = path.read_bytes().decode("utf-8", errors="replace")
        metadata, patterns = _rules(rules_dir)
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as err:
        _LOGGER.warning("Busca por texto não rodou em %s: %s", path.name, type(err).__name__)
        return []
    out: list[dict[str, Any]] = []
    for rule, regexes in patterns.items():
        for n, (start, end) in enumerate(sorted(set(_positions(rule, regexes, text)))):
            if n >= MAX_HITS:
                break
            out.append({"path": str(path), "check_id": rule, "texto": True,
                        "start": {**_at(text, start), "offset": len(text[:start].encode("utf-8"))},
                        "end": _at(text, end), "extra": {"metadata": metadata.get(rule, {})}})
    return out


def _at(text: str, pos: int) -> dict[str, int]:
    return {"line": text.count("\n", 0, pos) + 1, "col": pos - text.rfind("\n", 0, pos)}

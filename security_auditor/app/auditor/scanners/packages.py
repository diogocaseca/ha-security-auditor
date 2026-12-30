"""Código dentro de pacotes compactados (.whl, .zip, .tar.gz...) que vêm junto com um componente.

As outras etapas leem os arquivos soltos. Uma integração pode trazer o próprio código e as bibliotecas dentro de
pacotes e carregá-los de lá: sem esta etapa, nada disso era analisado nem avisado.

- Nada é executado nem instalado. Só os arquivos de código são gravados, na pasta de trabalho, com o hash do conteúdo
  como nome (o caminho escrito no pacote nunca vira caminho no disco).
- Cada conteúdo é analisado uma vez (Semgrep, Bandit e as heurísticas de ofuscação) e o resumo fica em cache, só com
  regra e linha: o mesmo pacote não custa nada na varredura seguinte.
- Bibliotecas comuns usam eval, subprocess etc.: esses recursos vão juntos num achado Médio por componente. Só ganha
  achado próprio, com o nível da regra, o pacote com algo que uma biblioteca normal não faz (ver ``_stands_out``).
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import logging
import lzma
import shutil
import tarfile
import time
import zipfile
import zlib
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from ..inventory import Component, Inventory
from ..models import ComponentType, Finding, Severity, en_text
from ..resources import postponed
from ..tools import ToolTimeoutError, run_tool
from . import static, text_search
from .base import ScanContext
from .obfuscation import _MAGIC, _NATIVE_SUFFIXES, _TEXTS, _scan_python

_LOGGER = logging.getLogger(__name__)

TAR_SUFFIXES = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")
ZIP_SUFFIXES = (".whl", ".zip", ".egg", ".pyz")
MAX_TOTAL = 400 * 1024 * 1024  # descompactado, por pacote
MAX_MEMBERS = 20_000
MAX_NESTED = 50 * 1024 * 1024  # pacote dentro de pacote, lido na memória
MAX_DEPTH = 2
BATCH = 300
BUDGET = 20 * 60  # segundos por varredura; o que não couber continua na próxima
BUDGET_LIGHT = 10 * 60
CACHE = "pacotes_analisados.json"
CACHE_DAYS = 90
CACHE_REVISION = 1  # aumente ao mudar o que é guardado ou as heurísticas de ofuscação
SHOWN = 12  # ocorrências listadas no achado
COMMON_SHOWN = 30  # pacotes listados no achado de recursos sensíveis
# Regras de nível Alto que bibliotecas conhecidas acionam o tempo todo (click, pygments, beartype...).
LIBRARY_RULES = frozenset({"auditor.py.eval-dinamico", "auditor.py.shell-true",
                           "auditor.py.instalacao-de-pacote-em-tempo-de-execucao"})
_now = time.monotonic  # trocado nos testes

RULE = "auditor.pacote.codigo-a-revisar"
RULE_COMMON = "auditor.pacote.recursos-sensiveis"
RULE_CLEAN = "auditor.pacote.analisado"
RULE_UNREAD = "auditor.pacote.nao-analisado"


@dataclass
class Package:
    comp: Component
    path: Path
    code: dict[str, str] = field(default_factory=dict)  # caminho dentro do pacote -> hash do conteúdo
    compiled: list[tuple[str, str]] = field(default_factory=list)  # (caminho, "pyc" ou tipo do binário)
    problems: list[tuple[str, str]] = field(default_factory=list)  # o que ficou sem ler (português, inglês)


def _is_tar(name: str) -> bool:
    return name.lower().endswith(TAR_SUFFIXES)


def is_package(path: Path) -> bool:
    """Pelo conteúdo, e não só pelo nome: um zip com outra extensão também conta."""
    if path.name.lower().endswith(TAR_SUFFIXES + ZIP_SUFFIXES):
        return True
    try:
        with path.open("rb") as fh:
            return fh.read(4) == b"PK\x03\x04"
    except OSError:
        return False


def _members(source: IO[bytes], tar: bool) -> Iterator[tuple[str, int, IO[bytes]]]:
    """(caminho, tamanho declarado, leitor) de cada arquivo; links e entradas especiais ficam de fora."""
    if tar:
        with tarfile.open(fileobj=source, mode="r:*") as tf:
            for member in tf:
                if member.isfile() and (fh := tf.extractfile(member)) is not None:
                    with fh:
                        yield member.name, member.size, fh
        return
    with zipfile.ZipFile(source) as zf:
        for info in zf.infolist():
            if not info.is_dir():
                with zf.open(info) as fh:
                    yield info.filename, info.file_size, fh


def _kind(name: str, head: bytes) -> str | None:
    lower = name.lower()
    if lower.endswith((".pyc", ".pyo")):
        return "pyc"
    for magic, label in _MAGIC.items():
        if head.startswith(magic) and (magic != b"MZ" or lower.endswith((".exe", ".dll", ".pyd", ".bin"))):
            return label
    return "nativo" if lower.endswith(_NATIVE_SUFFIXES) else None


def read_package(pkg: Package, source: IO[bytes], name: str, workdir: Path, known: set[str], max_file: int,
                 prefix: str = "", depth: int = 1, budget: list[int] | None = None) -> None:
    """Lê o pacote e grava em ``workdir`` só o código cujo conteúdo ainda não é conhecido."""
    left = budget if budget is not None else [MAX_TOTAL, MAX_MEMBERS]
    where = prefix.rstrip("!/") or name
    try:
        for member, size, fh in _members(source, _is_tar(name)):
            left[0] -= size
            left[1] -= 1
            if left[0] < 0 or left[1] < 0:
                pkg.problems.append((f"{where}: grande demais; o resto não foi lido",
                                     f"{where}: too large; the rest was not read"))
                return
            inner = prefix + " ".join(member.split())[:300]
            lower = member.lower()
            code = lower.endswith((*static.PY_SUFFIXES, ".pyw", *static.JS_SUFFIXES)) and not lower.endswith(".d.ts")
            head = fh.read(4)
            if kind := _kind(member, head):
                pkg.compiled.append((inner, kind))
                continue
            nested = head == b"PK\x03\x04" or _is_tar(member)
            if not code and not nested:
                continue
            limit = MAX_NESTED if nested else max_file
            data = head + fh.read(limit + 1 - len(head))
            if len(data) > limit:
                pkg.problems.append((f"{inner}: maior que o limite", f"{inner}: over the size limit"))
            elif nested:
                if depth >= MAX_DEPTH:
                    pkg.problems.append((f"{inner}: pacote dentro de pacote", f"{inner}: package inside a package"))
                else:
                    read_package(pkg, io.BytesIO(data), member, workdir, known, max_file, inner + "!/", depth + 1, left)
            else:
                suffix = ".py" if lower.endswith((".py", ".pyw")) else Path(lower).suffix
                digest = hashlib.sha256(data).hexdigest() + suffix
                pkg.code[inner] = digest
                if digest not in known:
                    known.add(digest)
                    (workdir / digest).write_bytes(data)
    except RuntimeError:  # zipfile: protegido por senha (NotImplementedError, de compressão desconhecida, também cai aqui)
        pkg.problems.append((f"{where}: protegido por senha ou com compressão desconhecida",
                             f"{where}: password-protected or with unknown compression"))
    except (OSError, EOFError, ValueError, zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError) as err:
        pkg.problems.append((f"{where}: não abriu ({type(err).__name__})",
                             f"{where}: could not be opened ({type(err).__name__})"))


def _load_cache(path: Path, key: str) -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data["chave"] != key:
            return {}
        oldest = time.time() - CACHE_DAYS * 86400
        return {k: v for k, v in data["arquivos"].items() if v["em"] > oldest and isinstance(v["achados"], list)}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def _save_cache(path: Path, key: str, files: dict[str, dict[str, Any]]) -> None:
    tmp = path.with_suffix(".tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps({"chave": key, "arquivos": files}, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)
    except OSError as err:
        _LOGGER.warning("Não foi possível salvar os pacotes já analisados: %s", err)


async def _analyse(ctx: ScanContext, batch: list[Path]) -> dict[str, dict[str, Any]]:
    """Resumo de cada arquivo do lote: [regra, nível, título, título em inglês, linha]."""
    out: dict[str, dict[str, Any]] = {p.name: {"em": time.time(), "achados": []} for p in batch}
    texts: dict[str, str] = {}
    for p in batch:
        if p.suffix != ".py":
            continue
        raw = p.read_bytes()
        texts[p.name] = text = raw.decode("utf-8", errors="replace")
        for rule, line in _scan_python(text):
            sev, title, _why, title_en, _why_en = _TEXTS[rule]
            out[p.name]["achados"].append([f"auditor.ofuscacao.{rule}", int(sev), title, title_en, line])

    if any(p.suffix == ".py" for p in batch):
        try:
            res = await run_tool(["bandit", "-f", "json", "-q", "--skip", static.BANDIT_SKIP,
                                  *[str(p) for p in batch if p.suffix == ".py"]],
                                 home=ctx.workdir / "bandit-home", timeout=static.BANDIT_TIMEOUT)
            if res.returncode not in (0, 1):
                raise RuntimeError(f"código {res.returncode}: {res.stderr[-200:]}")
            for r in json.loads(res.stdout)["results"]:
                _add_bandit(out, texts, r)
        except (RuntimeError, ValueError, KeyError, ToolTimeoutError) as err:
            _LOGGER.warning("Bandit falhou num lote de código de pacotes: %s", err)
            for p in batch:
                if p.suffix == ".py":
                    out[p.name]["parcial"] = True

    # Depois do Bandit: a sintaxe nova que o Semgrep não lê é trocada pela antiga, sem mudar as linhas.
    for p in batch:
        if p.name in texts and (rewritten := static.rewrite_new_syntax(texts[p.name])) is not None:
            p.write_text(rewritten, encoding="utf-8")
    configs = [a for d in static.PHASE1_RULE_DIRS for a in ("--config", str(ctx.paths.rules_dir / "semgrep" / d))]
    memory = ctx.profile.semgrep_max_memory_mb
    data = await static._semgrep_resilient(ctx, configs, ["--max-memory", str(memory)] if memory else [],
                                           ctx.workdir / "semgrep-home", batch)
    for r in data.get("results", []):
        _add_semgrep(out, r)
    errors: dict[str, str] = {}
    for err in data.get("errors", []):
        name = Path(err.get("path") or (err.get("spans") or [{}])[0].get("file") or "").name
        if name in out:
            out[name]["parcial"] = True
            kind = err.get("type")
            errors[name] = str(kind[0] if isinstance(kind, list) and kind else kind)
    for p in batch:
        if p.suffix != ".py" and errors.get(p.name) in static.BLIND_ERRORS | {"Timeout"}:
            found = {h[0] for h in out[p.name]["achados"]}
            for r in text_search.search(p, ctx.paths.rules_dir):
                if r["check_id"] not in found:
                    _add_semgrep(out, r)
    return out


def _add_semgrep(out: dict[str, dict[str, Any]], r: dict[str, Any]) -> None:
    meta = (r.get("extra") or {}).get("metadata") or {}
    rule = static._rule_id(r)
    path, start = Path(r["path"]), r.get("start") or {}
    sev = static.SEVERITY_BY_LABEL.get(str(meta.get("severidade", "media")), Severity.MEDIUM)
    if rule == static.TOKEN_RULE and static._token_to_local_api(path, start.get("offset")):
        rule, sev = static.LOCAL_TOKEN_RULE, Severity.LOW
    if path.name in out:
        title = str(meta.get("titulo") or rule)
        out[path.name]["achados"].append([rule, int(sev), title, str(meta.get("titulo_en") or title),
                                          start.get("line")])


def _add_bandit(out: dict[str, dict[str, Any]], texts: dict[str, str], r: dict[str, Any]) -> None:
    name, test, line = Path(r["filename"]).name, str(r.get("test_id", "")), r.get("line_number")
    if name not in out:
        return
    sev = static._bandit_severity(str(r.get("issue_severity", "LOW")), str(r.get("issue_confidence", "LOW")), test)
    if test == "B506":
        sev = static._yaml_load_severity(str(r.get("code") or ""), sev)
    elif test == "B202" and static._tar_fallback(Path(r["filename"]), line):
        sev = Severity.LOW
    fallback = str(r.get("test_name", test)).replace("_", " ")
    out[name]["achados"].append([f"bandit.{test}", int(sev), static._BANDIT_INFO.get(test, ("", fallback))[1],
                                 static._BANDIT_EN.get(test, (fallback,))[0], line])


class PackageScanner:
    name = "pacotes_embutidos"

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        inv: Inventory = ctx.inventory()
        packages = await asyncio.to_thread(
            lambda: [Package(c, f) for c in inv.components for f in c.files if is_package(f)])
        if not packages:
            return []
        if reason := await ctx.wait_resources(self.name, ctx.guard.min_free_mb / 2):
            return [postponed("auditor", ComponentType.SYSTEM, "código dentro de pacotes", reason)]
        workdir = ctx.workdir / "pacotes"
        workdir.mkdir(parents=True, exist_ok=True)
        cache_path = ctx.paths.cache_dir / CACHE
        key = f"{static.analysis_key(ctx.paths.rules_dir)}:{CACHE_REVISION}"
        cache = _load_cache(cache_path, key)
        try:
            known = set(cache)
            for pkg in packages:
                ctx.set_progress(self.name, pkg.path.name)
                await asyncio.to_thread(self._read, pkg, workdir, known, ctx.options.max_file_bytes)
            used = {d for pkg in packages for d in pkg.code.values()}
            for digest in used & cache.keys():
                cache[digest]["em"] = time.time()
            # Pacotes menores primeiro: um grande gastava o tempo todo e os de um arquivo só ficavam de fora.
            todo = [workdir / d for pkg in sorted(packages, key=lambda p: len(p.code))
                    for d in dict.fromkeys(pkg.code.values()) if d not in cache]
            todo = list(dict.fromkeys(todo))
            deadline = _now() + (BUDGET_LIGHT if ctx.profile.light else BUDGET)
            for i in range(0, len(todo), BATCH):
                if i and _now() >= deadline:
                    break
                await ctx.pause()
                ctx.set_progress(self.name, f"{i} de {len(todo)} arquivos")
                cache.update(await _analyse(ctx, todo[i:i + BATCH]))
                _save_cache(cache_path, key, cache)  # a cada lote: uma varredura interrompida continua daqui
            _save_cache(cache_path, key, cache)
            _LOGGER.info("Pacotes: %d pacote(s), %d arquivo(s) de código diferentes, %d analisados agora",
                         len(packages), len(used), sum(p.name in cache for p in todo))
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        findings: list[Finding] = []
        for comp in inv.components:
            if mine := [p for p in packages if p.comp is comp]:
                findings.extend(_findings(inv, comp, mine, cache))
        return findings

    @staticmethod
    def _read(pkg: Package, workdir: Path, known: set[str], max_file: int) -> None:
        try:
            with pkg.path.open("rb") as fh:
                read_package(pkg, fh, pkg.path.name, workdir, known, max_file)
        except OSError as err:
            pkg.problems.append((f"não abriu ({type(err).__name__})", f"could not be opened ({type(err).__name__})"))


def _hits(pkg: Package, cache: dict[str, dict[str, Any]]) -> list[tuple[int, str, str, str, int | None, str]]:
    """(nível, regra, título, título em inglês, linha, caminho) do pacote, do mais grave ao menos grave."""
    out = [(sev, rule, title, title_en, line, path) for path, digest in pkg.code.items()
           for rule, sev, title, title_en, line in cache.get(digest, {}).get("achados", [])]
    for path, kind in pkg.compiled:
        if kind == "pyc":
            out.append((int(Severity.HIGH), "auditor.compilado.pyc-solto", "Código Python compilado (.pyc)",
                        "Compiled Python (.pyc)", None, path))
        else:
            # Um .whl com biblioteca nativa é comum (psutil, pydantic): menos grave que um binário solto na pasta.
            out.append((int(Severity.MEDIUM), "auditor.compilado.binario", "Arquivo compilado", "Compiled file", None,
                        path))
    return sorted(out, key=lambda h: (-h[0], h[5], h[4] or 0))


def _stands_out(hit: tuple[int, str, str, str, int | None, str]) -> bool:
    """Algo que uma biblioteca comum não faz: esconder código, baixar e executar, ler segredos ou tokens do HA."""
    severity, rule = hit[0], hit[1]
    if rule == "auditor.py.tokens-de-acesso":
        return True
    return severity >= Severity.HIGH and rule not in LIBRARY_RULES and not rule.startswith("bandit.")


def _findings(inv: Inventory, comp: Component, packages: list[Package], cache: dict[str, dict[str, Any]]) -> list[Finding]:
    out: list[Finding] = []
    clean: list[Package] = []
    common: list[tuple[str, list[tuple[int, str, str, str, int | None, str]]]] = []
    unread: list[tuple[str, str]] = []
    for pkg in packages:
        rel = inv.rel(pkg.path)
        unread += [(f"{rel}: {pt}", f"{rel}: {en}") for pt, en in pkg.problems]
        if missing := sum(d not in cache for d in pkg.code.values()):
            unread.append((f"{rel}: {missing} de {len(pkg.code)} arquivos ficaram para a próxima varredura",
                           f"{rel}: {missing} of {len(pkg.code)} files left for the next scan"))
        if partial := sum(bool(cache.get(d, {}).get("parcial")) for d in pkg.code.values()):
            unread.append((f"{rel}: {partial} arquivo(s) analisado(s) só em parte",
                           f"{rel}: {partial} file(s) only partially analysed"))
        hits = [h for h in _hits(pkg, cache) if h[0] >= Severity.MEDIUM]
        if any(_stands_out(h) for h in hits):
            out.append(_review(comp, rel, pkg, hits))
        elif hits:
            common.append((rel, hits))
        elif pkg.code and not (pkg.problems or missing or partial):  # só o que foi lido por inteiro
            clean.append(pkg)
    if common:
        out.append(_common(comp, common))
    if clean:
        out.append(_summary(comp, RULE_CLEAN, Severity.INFO, "Código dentro de pacotes, sem nada a destacar",
                            f"O componente traz {len(clean)} pacote(s) compactado(s) com código lido por inteiro em "
                            "que nenhuma regra de nível Médio ou maior foi acionada.",
                            "Nenhuma ação obrigatória.",
                            "Code inside packages, nothing to highlight",
                            f"The component ships {len(clean)} compressed package(s) with fully read code in which "
                            "no rule of Medium level or above matched.",
                            "No action required.",
                            [f"{inv.rel(p.path)} ({len(p.code)})" for p in clean]))
    if unread:
        more = f" E mais {len(unread) - SHOWN}." if len(unread) > SHOWN else ""
        more_en = f" And {len(unread) - SHOWN} more." if len(unread) > SHOWN else ""
        out.append(_summary(comp, RULE_UNREAD, Severity.LOW, "Pacote com código que não foi analisado por inteiro",
                            "Parte do conteúdo dos pacotes compactados deste componente ficou sem análise: "
                            + "; ".join(pt for pt, _ in unread[:SHOWN]) + "." + more,
                            "Se o componente for pouco conhecido, abra o pacote e revise o conteúdo.",
                            "Package with code that was not fully analysed",
                            "Part of the content of this component's compressed packages was not analysed: "
                            + "; ".join(en for _, en in unread[:SHOWN]) + "." + more_en,
                            "If the component is not well known, open the package and review its content.", []))
    return out


def _common(comp: Component, packages: list[tuple[str, list[tuple[int, str, str, str, int | None, str]]]]) -> Finding:
    hits = [h for _, hs in packages for h in hs]
    pt, en = _titles(hits)
    packages = sorted(packages, key=lambda p: (-len(p[1]), p[0]))
    lines = [f"{rel}: " + ", ".join(f"{r} ({n})" for r, n in Counter(h[1] for h in hs).most_common())
             for rel, hs in packages]
    rules = ",".join(sorted({h[1] for h in hits}))
    return _summary(
        comp, RULE_COMMON, Severity.MEDIUM, "Pacotes compactados com recursos sensíveis",
        f"{len(packages)} pacote(s) compactado(s) deste componente têm código que usa recursos sensíveis: {pt}. "
        "Bibliotecas conhecidas fazem isso de forma legítima, por isso eles aparecem juntos num achado só.",
        "Veja se os pacotes são bibliotecas conhecidas e se o componente explica por que os traz compactados.",
        "Compressed packages using sensitive features",
        f"{len(packages)} compressed package(s) of this component have code that uses sensitive features: {en}. "
        "Well-known libraries do this legitimately, so they are listed together in a single finding.",
        "Check whether the packages are known libraries and whether the component explains why it ships them "
        "compressed.", lines, shown=COMMON_SHOWN, key=f"{RULE_COMMON}:{_short(rules)}")


def _titles(hits: list[tuple[int, str, str, str, int | None, str]]) -> tuple[str, str]:
    count = Counter((h[2], h[3]) for h in hits).most_common()
    return ", ".join(f"{t[0]} ({n})" for t, n in count), ", ".join(f"{t[1]} ({n})" for t, n in count)


def _short(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _review(comp: Component, rel: str, pkg: Package, hits: list[tuple[int, str, str, str, int | None, str]]) -> Finding:
    pt, en = _titles(hits)
    # Uma ocorrência de cada regra primeiro, para uma regra repetida não esconder as outras.
    first = {h[1]: h for h in reversed(hits)}
    shown = sorted(first.values(), key=lambda h: (not _stands_out(h), -h[0]))
    shown += [h for h in hits if h not in shown]
    lines = [f"[{h[1]}] {h[5]}{f':{h[4]}' if h[4] else ''}" for h in shown[:SHOWN]]
    if len(hits) > SHOWN:
        lines.append(f"… +{len(hits) - SHOWN}")
    rules = ",".join(sorted({h[1] for h in hits}))
    return Finding(
        component=comp.name, component_type=comp.component_type, category="pacote_embutido", rule_id=RULE,
        severity=Severity(max(h[0] for h in hits if _stands_out(h))), title="Código a revisar dentro de um pacote compactado",
        explanation=(f"O pacote tem {len(pkg.code)} arquivo(s) de código que não aparecem soltos na pasta. As regras "
                     f"encontraram: {pt}. Pelo menos um deles não é comum em bibliotecas; o nível é o dele."),
        recommendation=("Veja se o pacote é uma biblioteca conhecida ou código do próprio autor e se o componente "
                        "explica por que o traz compactado."),
        en=en_text("Code to review inside a compressed package",
                   f"The package has {len(pkg.code)} code file(s) that do not appear loose in the folder. The rules "
                   f"found: {en}. At least one of them is not common in libraries; the level is its own.",
                   "Check whether the package is a known library or the author's own code and whether the component "
                   "explains why it ships it compressed."),
        file=rel, snippet="\n".join(lines), source="auditor",
        # As regras entram na identidade: um pacote ignorado volta a aparecer se passar a ter outra coisa.
        extra={"fingerprint_key": f"pacote:{_short(rules)}", "chave_estavel": True},
    )


def _summary(comp: Component, rule: str, severity: Severity, title: str, why: str, action: str, title_en: str,
             why_en: str, action_en: str, lines: list[str], shown: int = SHOWN, key: str | None = None) -> Finding:
    if len(lines) > shown:
        lines = [*lines[:shown], f"… +{len(lines) - shown}"]
    return Finding(
        component=comp.name, component_type=comp.component_type, category="pacote_embutido", rule_id=rule,
        severity=severity, title=title, explanation=why, recommendation=action,
        en=en_text(title_en, why_en, action_en), snippet="\n".join(lines) or None, source="auditor",
        extra={"fingerprint_key": key or rule, "chave_estavel": True},
    )

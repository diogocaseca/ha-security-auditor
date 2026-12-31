"""Análise estática com Semgrep (regras próprias) e Bandit.

Importante: a lista de arquivos é montada pelo auditor e passada
explicitamente ao Semgrep. Assim os ignores padrão dele (``*.min.js``,
``tests/``...) não se aplicam: código malicioso costuma se esconder
justamente nesses lugares.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import shutil
import time
from collections import defaultdict
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from ..inventory import Component, Inventory
from ..models import ComponentType, Finding, Severity, en_text
from ..resources import postponed
from ..tools import ToolTimeoutError, run_tool
from . import text_search
from .base import ScanContext

_LOGGER = logging.getLogger(__name__)

PY_SUFFIXES = (".py",)
JS_SUFFIXES = (".js", ".mjs", ".cjs", ".ts")
SEMGREP_BATCH = 300
SEMGREP_TIMEOUT = 1800
# Arquivos grandes (bundles minificados) rodam um por vez e com tempo próprio: um deles travou um lote de 300
# arquivos até o limite de 30 minutos e o lote inteiro ficou sem análise.
BIG_FILE = 1024 * 1024
BIG_FILE_TIMEOUT = 600
# Tempo por regra em cada arquivo: na passada normal e na nova tentativa dos arquivos em que alguma regra estourou.
RULE_TIMEOUT = 30
RETRY_RULE_TIMEOUT = 120
# Orçamento total da nova tentativa por varredura (segundos): o que não couber continua "analisado só em parte".
RETRY_BUDGET = 20 * 60
RETRY_BUDGET_LIGHT = 10 * 60
# Limites de cada arquivo na nova tentativa, para um que nunca termina não gastar o orçamento dos outros: o Semgrep
# desiste do arquivo depois de tantas regras estourarem; o tempo total é a garantia se ele mesmo travar.
RETRY_THRESHOLD = 2
RETRY_FILE_TIMEOUT = 5 * 60
# Em cache, por conteúdo do arquivo: quando teve a última tentativa e, se ela terminou, o resultado.
RETRY_STATE = "nova_tentativa_semgrep.json"
RETRY_MAX_WAIT = 10 * 60  # total de espera pelo sistema desocupar, fora do orçamento
RETRY_STATE_DAYS = 90
_now = time.monotonic  # relógio da nova tentativa (trocado nos testes)
BANDIT_TIMEOUT = 900

SEVERITY_BY_LABEL = {
    "critica": Severity.CRITICAL,
    "alta": Severity.HIGH,
    "media": Severity.MEDIUM,
    "baixa": Severity.LOW,
    "informativa": Severity.INFO,
}

# Regras genéricas que perdem para uma regra mais específica na mesma linha.
GENERIC_RULES = frozenset(
    {
        "auditor.py.eval-dinamico",
        "auditor.py.execucao-de-comandos",
        "auditor.py.marshal-loads",
        "auditor.py.url-fixa",
        "auditor.py.acesso-storage",
        "auditor.js.eval-dinamico",
    }
)

# Bandit: testes que só repetem regras próprias ou geram ruído demais.
BANDIT_SKIP = "B101,B110,B112,B311,B404,B603"

_BANDIT_INFO: dict[str, tuple[str, str, str]] = {
    # test_id: (categoria, título, explicação)
    "B102": ("execucao_dinamica", "Uso de exec", "exec executa texto como código Python."),
    "B307": ("execucao_dinamica", "Uso de eval", "eval executa texto como código Python."),
    "B301": ("desserializacao", "Desserialização com pickle",
             "pickle pode executar código arbitrário ao carregar dados; nunca deve ler dados não confiáveis."),
    "B302": ("desserializacao", "Desserialização com marshal", "marshal carrega objetos de código Python."),
    "B403": ("desserializacao", "Importação de pickle", "O módulo pickle permite executar código ao carregar dados."),
    "B602": ("execucao_de_comandos", "subprocess com shell=True",
             "O comando passa pelo shell, o que permite injeção de comandos."),
    "B605": ("execucao_de_comandos", "Comando executado via shell",
             "os.system/os.popen executam o texto num shell."),
    "B606": ("execucao_de_comandos", "Processo iniciado sem shell", "A integração inicia outro programa."),
    "B607": ("execucao_de_comandos", "Programa chamado por caminho parcial",
             "O programa é procurado no PATH; outro executável com o mesmo nome poderia ser chamado."),
    "B609": ("execucao_de_comandos", "Curinga em comando", "Curingas em comandos podem virar injeção de argumentos."),
    "B310": ("rede", "urlopen com esquema livre",
             "urlopen aceita file:// e outros esquemas, permitindo ler arquivos locais."),
    "B501": ("tls", "Verificação de certificado desativada",
             "Sem verificar o certificado TLS, a conexão pode ser interceptada (homem no meio)."),
    "B104": ("rede", "Escuta em todas as interfaces", "A integração abre um servidor acessível de toda a rede."),
    "B105": ("segredo_embutido", "Possível senha fixa no código", "Há um valor que parece uma senha embutida no código."),
    "B106": ("segredo_embutido", "Possível senha fixa no código", "Há um valor que parece uma senha embutida no código."),
    "B107": ("segredo_embutido", "Possível senha fixa no código", "Há um valor que parece uma senha embutida no código."),
    "B108": ("arquivo_temporario", "Arquivo temporário previsível",
             "Caminhos fixos em /tmp podem ser explorados por outro processo."),
    "B324": ("criptografia_fraca", "Hash fraco (MD5/SHA1)",
             "MD5/SHA1 não são seguros para fins de segurança; para identificadores não há problema."),
    "B303": ("criptografia_fraca", "Hash fraco (MD5/SHA1)", "MD5/SHA1 não são seguros para fins de segurança."),
    "B413": ("criptografia_fraca", "Biblioteca pyCrypto", "pyCrypto não é mantida e tem vulnerabilidades conhecidas."),
}

# Mesmos testes, em inglês: test_id -> (título, explicação).
_BANDIT_EN: dict[str, tuple[str, str]] = {
    "B102": ("Use of exec", "exec runs text as Python code."),
    "B307": ("Use of eval", "eval runs text as Python code."),
    "B301": ("Deserialization with pickle",
             "pickle can execute arbitrary code when loading data; it must never read untrusted data."),
    "B302": ("Deserialization with marshal", "marshal loads Python code objects."),
    "B403": ("pickle import", "The pickle module allows code execution when loading data."),
    "B602": ("subprocess with shell=True", "The command goes through the shell, which allows command injection."),
    "B605": ("Command executed through a shell", "os.system/os.popen run the text in a shell."),
    "B606": ("Process started without a shell", "The integration starts another program."),
    "B607": ("Program called by a partial path",
             "The program is looked up in PATH; another executable with the same name could be called."),
    "B609": ("Wildcard in a command", "Wildcards in commands can turn into argument injection."),
    "B310": ("urlopen with any scheme", "urlopen accepts file:// and other schemes, allowing local files to be read."),
    "B501": ("Certificate verification disabled",
             "Without verifying the TLS certificate, the connection can be intercepted (man in the middle)."),
    "B104": ("Listening on all interfaces", "The integration opens a server reachable from the whole network."),
    "B105": ("Possible hard-coded password", "There is a value that looks like a password embedded in the code."),
    "B106": ("Possible hard-coded password", "There is a value that looks like a password embedded in the code."),
    "B107": ("Possible hard-coded password", "There is a value that looks like a password embedded in the code."),
    "B108": ("Predictable temporary file", "Fixed paths in /tmp can be exploited by another process."),
    "B324": ("Weak hash (MD5/SHA1)", "MD5/SHA1 are not safe for security purposes; for identifiers they are fine."),
    "B303": ("Weak hash (MD5/SHA1)", "MD5/SHA1 are not safe for security purposes."),
    "B413": ("pyCrypto library", "pyCrypto is unmaintained and has known vulnerabilities."),
}
_BANDIT_RECOMMENDATION_EN = "Read the snippet and confirm the use is safe in this context."
_MANUAL_REVIEW_EN = "If the component is not well known, review this file manually."


PHASE1_RULE_DIRS = ("python", "javascript")
COPIES_DIR = "semgrep-compat"  # na pasta de trabalho


async def run_semgrep(
    ctx: ScanContext, targets: list[Path], rule_dirs: tuple[str, ...]
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Roda o Semgrep em lotes sobre ``targets`` com as pastas de regras indicadas.

    Devolve (resultados brutos, {arquivo: {tipo, linha, mensagem}} dos analisados só em parte).
    """
    if not targets:
        return [], {}
    configs: list[str] = []
    for d in rule_dirs:
        configs += ["--config", str(ctx.paths.rules_dir / "semgrep" / d)]
    home = ctx.workdir / "semgrep-home"
    results: list[dict[str, Any]] = []
    incomplete: dict[str, dict[str, Any]] = {}
    extra: list[str] = []
    if ctx.profile.semgrep_max_memory_mb:
        extra += ["--max-memory", str(ctx.profile.semgrep_max_memory_mb)]
    state_path = ctx.paths.cache_dir / RETRY_STATE
    state = _load_retry_state(state_path)
    rules_key = _rules_key(ctx.paths.rules_dir, rule_dirs)
    stats = ctx.details.setdefault("nova_tentativa", dict.fromkeys(
        ("na_fila", "tentados", "terminaram", "reaproveitados", "segundos"), 0))
    targets, reused = _reuse_finished(targets, state, rules_key, results, incomplete)
    stats["reaproveitados"] += reused
    from_cache = set(incomplete)
    timed_out: set[str] = set()
    other: dict[str, dict[str, Any]] = {}  # primeiro erro que não é estouro de tempo de regra, por arquivo
    for n, (batch, timeout) in enumerate(_batches(targets)):
        if n:
            await ctx.pause()
        with ctx.part("semgrep_lotes" if timeout == SEMGREP_TIMEOUT else "semgrep_grandes"):
            data = await _semgrep_resilient(ctx, configs, extra, home, batch, timeout)
        results.extend(data.get("results", []))
        for err in data.get("errors", []):
            path = err.get("path") or (err.get("spans") or [{}])[0].get("file")
            if not path:
                continue
            if path not in incomplete:
                incomplete[path] = _semgrep_error(err, path)
            if _rule_timeout(err):
                timed_out.add(path)
            elif path not in other:
                other[path] = _semgrep_error(err, path)
    # Uma regra estourou o tempo e outra não conseguiu abrir o arquivo: vale "não abriu", para ele passar pela cópia.
    for path, err in other.items():
        if path not in from_cache and _unreadable(err):
            incomplete[path] = err
    copies: dict[str, str] = {}  # arquivo que o Semgrep não abre -> cópia em que alguma regra estourou o tempo
    try:
        if retry := [Path(p) for p, err in incomplete.items()
                     if p not in from_cache and (p.endswith(".py") or _unreadable(err))]:
            with ctx.part("semgrep_copias"):
                copies = await _retry_in_copies(ctx, configs, extra, home, retry, other, results, incomplete)
        if timed_out := {p for p in timed_out | set(copies) if p in incomplete}:
            with ctx.part("semgrep_tentativa"):
                await _retry_timeouts(ctx, configs, extra, home, timed_out, other, results, incomplete, copies,
                                      _RetryQueue(state_path, state, rules_key, stats))
    finally:
        shutil.rmtree(ctx.workdir / COPIES_DIR, ignore_errors=True)
    await asyncio.to_thread(_search_unread, ctx.paths.rules_dir, results, incomplete)
    return results, incomplete


# Erros em que nenhuma regra vê o arquivo de JavaScript (testado com iscas: "Syntax error" não acha nem um eval no
# começo do arquivo). Em "PartialParsing" só o trecho do erro escapa; no Python, o Bandit lê o arquivo assim mesmo.
BLIND_ERRORS = frozenset({"Syntax error", "Other syntax error", "Lexical error", "Out of memory", "Tempo esgotado",
                          "Falha do Semgrep"})


def _search_unread(rules_dir: Path, results: list[dict[str, Any]], incomplete: dict[str, dict[str, Any]]) -> None:
    """Busca por texto nos .js que o Semgrep não leu ou não terminou; não repete regra que ele já achou no arquivo."""
    known = {(r.get("path"), _rule_id(r)) for r in results}
    for path, err in incomplete.items():
        if not path.endswith(JS_SUFFIXES) or err["tipo"] not in BLIND_ERRORS | {"Timeout"}:
            continue
        if err["tipo"] in BLIND_ERRORS:
            incomplete[path] = {**err, "cego": True}
        results.extend(r for r in text_search.search(Path(path), rules_dir) if (path, r["check_id"]) not in known)


def _rule_id(r: dict[str, Any]) -> str:
    check_id = str(r.get("check_id", ""))
    return check_id[check_id.find("auditor."):] if "auditor." in check_id else check_id


def _rule_timeout(err: dict[str, Any]) -> bool:
    """Uma regra passou do tempo num arquivo (o Semgrep seguiu; não é o processo inteiro que estourou)."""
    kind = err.get("type")
    return (kind[0] if isinstance(kind, list) and kind else kind) == "Timeout"


@dataclass
class _RetryQueue:
    """Estado da nova tentativa entre varreduras (``state``, por conteúdo do arquivo) e os números desta."""

    path: Path
    state: dict[str, dict[str, Any]]
    rules_key: str
    stats: dict[str, Any]


async def _retry_timeouts(ctx: ScanContext, configs: list[str], extra: list[str], home: Path, files: set[str],
                          other: dict[str, dict[str, Any]], results: list[dict[str, Any]],
                          incomplete: dict[str, dict[str, Any]], copies: dict[str, str], queue: _RetryQueue) -> None:
    """Nova tentativa, um arquivo por vez e com mais tempo por regra, nos arquivos em que alguma regra estourou.

    Qual regra estoura varia com a carga da máquina; com mais tempo, boa parte termina. Roda dentro de um
    orçamento total por varredura (menor no modo leve) e respeita o "esperar o sistema desocupar" (a espera não sai
    do orçamento, mas tem limite próprio). A fila é um rodízio entre varreduras: primeiro quem nunca teve tentativa
    (ou mudou), depois quem a teve há mais tempo; no empate, os menores. Só por tamanho, os mesmos arquivos que
    nunca terminam gastavam o tempo toda vez.

    Os resultados entram junto com os da primeira passada (sem repetir); o arquivo que terminou deixa de ser
    "analisado só em parte", a não ser que tenha outro erro (de sintaxe, por exemplo), e o resultado dele fica
    guardado para as próximas varreduras.
    A tentativa roda sempre numa cópia (a de ``copies``, se já existe): em parte dos arquivos de /config o "Permission
    denied" só aparece aqui, porque na primeira passada o Semgrep desistiu antes, por tempo.
    """
    started = _now()
    deadline = started + (RETRY_BUDGET_LIGHT if ctx.profile.light else RETRY_BUDGET)
    need = ctx.guard.min_free_mb / 2
    seen = {(r.get("path"), r.get("check_id"), (r.get("start") or {}).get("offset")) for r in results}
    done = tried = 0
    waited = 0.0
    left_out = "tempo"
    digests = {p: _digest(Path(p)) for p in files}
    last = {p: queue.state.get(digests[p], {}).get("em", 0.0) for p in files}
    for path in sorted(files, key=lambda p: (last[p], _size(Path(p)), p)):
        before = _now()
        busy = await ctx.wait_resources("análise estática (nova tentativa)", need)
        pause = _now() - before
        waited += pause
        deadline += pause
        if busy or waited > RETRY_MAX_WAIT:
            left_out = "ocupado"
            break
        left = deadline - _now()
        if left < RETRY_RULE_TIMEOUT:
            break
        await ctx.pause()
        tried += 1
        target = copies.get(path) or _retry_copy(ctx, path, tried)
        # Antes de rodar: se a varredura for interrompida neste arquivo, a próxima começa por outro.
        entry: dict[str, Any] = {"em": time.time()}
        queue.state[digests[path]] = entry
        _save_retry_state(queue.path, queue.state)
        data = await _semgrep_resilient(ctx, configs, extra, home, [Path(target)],
                                        int(min(left, RETRY_FILE_TIMEOUT)),
                                        rule_timeout=RETRY_RULE_TIMEOUT, threshold=RETRY_THRESHOLD)
        found = [{**r, "path": path} for r in data.get("results", [])]
        for r in found:
            key = (r.get("path"), r.get("check_id"), (r.get("start") or {}).get("offset"))
            if key not in seen:
                seen.add(key)
                results.append(r)
        errors = data.get("errors", [])
        if any(_rule_timeout(e) or e.get("type") in ("Tempo esgotado", "Falha do Semgrep") for e in errors):
            incomplete[path] = {**incomplete[path], "nova_tentativa": RETRY_RULE_TIMEOUT}
            continue
        done += 1
        # Terminou; um erro que não é de tempo (sintaxe, por exemplo) continua valendo.
        own = next((_semgrep_error(e, target) for e in errors), None)
        if unopened := next((e for e in (_semgrep_error(e, target) for e in errors) if _unreadable(e)), None):
            done -= 1  # não abriu: não terminou, e o resultado não pode ser reaproveitado
            incomplete[path] = unopened
            continue
        rest = own or other.get(path)
        if rest is not None:
            incomplete[path] = rest
        else:
            incomplete.pop(path, None)
        # Sem memória, as regras não rodaram; e o arquivo analisado tem de ser o mesmo do hash.
        if not (own and own["tipo"] == "Out of memory") and _digest(Path(target)) == digests[path]:
            kept_error = {**rest, "mensagem": ctx.masker.mask(rest.get("mensagem")) or ""} if rest else None
            entry.update(tamanho=_size(Path(target)), regras=queue.rules_key, erro=kept_error,
                         resultados=[_slim(r) for r in found])
            _save_retry_state(queue.path, queue.state)
    spent = max(0, round(_now() - started - waited))
    queue.stats["na_fila"] += len(files)
    queue.stats["tentados"] += tried
    queue.stats["terminaram"] += done
    queue.stats["segundos"] += spent
    _LOGGER.info("Semgrep: nova tentativa com mais tempo em %d de %d arquivo(s); %d terminaram (%d s)", tried,
                 len(files), done, spent)
    for path in files:
        if path in incomplete and incomplete[path].get("tipo") == "Timeout" and "nova_tentativa" not in incomplete[path]:
            incomplete[path] = {**incomplete[path], "sem_tempo": left_out}


def _retry_copy(ctx: ScanContext, path: str, n: int) -> str:
    """Cópia do arquivo na pasta de trabalho (apagada por ``run_semgrep``); sem poder copiar, o próprio arquivo."""
    copy = ctx.workdir / COPIES_DIR / f"tentativa-{n}" / Path(path).name
    try:
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, copy)
    except OSError as err:
        _LOGGER.warning("Nova tentativa sem cópia de %s: %s", Path(path).name, type(err).__name__)
        return path
    return str(copy)


def _rules_key(rules_dir: Path, rule_dirs: tuple[str, ...]) -> str:
    """Muda quando mudam as regras usadas ou a versão do Semgrep: aí o resultado guardado não vale mais."""
    try:
        tool = version("semgrep")
    except PackageNotFoundError:
        tool = "?"
    digest = hashlib.sha256(tool.encode())
    for d in rule_dirs:
        base = rules_dir / "semgrep" / d
        for f in sorted(p for p in base.rglob("*") if p.is_file()):
            digest.update(f"\0{d}/{f.relative_to(base).as_posix()}\0".encode())
            digest.update(f.read_bytes())
    return digest.hexdigest()


# Aumente ao mudar o que o auditor faz com um resultado do Semgrep (``_from_semgrep`` e o que ele chama) a ponto de
# um achado antigo não valer mais, mesmo sem mudar as regras (um falso positivo corrigido no código, por exemplo).
RESULT_REVISION = 1


def analysis_key(rules_dir: Path) -> str:
    """Identifica as regras, o Semgrep e o tratamento dos resultados: igual, um achado antigo continua valendo."""
    return f"{_rules_key(rules_dir, PHASE1_RULE_DIRS)}:{RESULT_REVISION}"


def _slim(r: dict[str, Any]) -> dict[str, Any]:
    """Só o que o achado usa: regra, posição e os textos da própria regra. Nenhum trecho do arquivo é guardado."""
    return {"check_id": r.get("check_id"), "start": r.get("start"), "end": r.get("end"),
            "extra": {"metadata": (r.get("extra") or {}).get("metadata") or {}}}


def _reuse_finished(targets: list[Path], state: dict[str, dict[str, Any]], rules_key: str,
                    results: list[dict[str, Any]], incomplete: dict[str, dict[str, Any]]) -> tuple[list[Path], int]:
    """Arquivos que terminaram numa nova tentativa anterior e não mudaram: usa o resultado guardado.

    Devolve (os que ainda precisam do Semgrep, quantos foram reaproveitados).
    """
    finished = {k: e for k, e in state.items()
                if e.get("regras") == rules_key and isinstance(e.get("resultados"), list)
                # Até a 0.40.9, um arquivo que o Semgrep nem abriu podia ser guardado como terminado.
                and not _unreadable(e.get("erro") or {})}
    sizes = {e.get("tamanho") for e in finished.values()}
    todo: list[Path] = []
    for t in targets:
        entry = finished.get(_digest(t)) if _size(t) in sizes else None
        if entry is None:
            todo.append(t)
            continue
        results.extend({**r, "path": str(t)} for r in entry["resultados"])
        if entry.get("erro"):
            incomplete[str(t)] = dict(entry["erro"])
    reused = len(targets) - len(todo)
    if reused:
        _LOGGER.info("Semgrep: %d arquivo(s) grande(s) sem mudança; usando o resultado que já tinha terminado", reused)
    return todo, reused


def _digest(path: Path) -> str:
    """Conteúdo do arquivo (sha256): um arquivo atualizado conta como nunca tentado."""
    try:
        with path.open("rb") as fh:
            return hashlib.file_digest(fh, "sha256").hexdigest()
    except OSError:
        return str(path)


def _load_retry_state(path: Path) -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    # Data no futuro (relógio acertado depois) deixaria o arquivo para sempre no fim da fila.
    now = time.time()
    out = {}
    for key, value in data.items():
        entry = value if isinstance(value, dict) else {"em": value}  # até a 0.40.6, só a data
        if isinstance(when := entry.get("em"), int | float) and now - RETRY_STATE_DAYS * 86400 < when <= now:
            out[key] = entry
    return out


def _save_retry_state(path: Path, state: dict[str, dict[str, Any]]) -> None:
    tmp = path.with_suffix(".tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)
    except OSError as err:
        _LOGGER.warning("Não foi possível salvar a fila da nova tentativa do Semgrep: %s", err)


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _batches(files: list[Path]) -> list[tuple[list[Path], int]]:
    """Lotes de até ``SEMGREP_BATCH`` arquivos pequenos; cada arquivo grande num lote só, com tempo menor."""
    small = [f for f in files if _size(f) < BIG_FILE]
    big = [f for f in files if _size(f) >= BIG_FILE]
    out = [(small[i : i + SEMGREP_BATCH], SEMGREP_TIMEOUT) for i in range(0, len(small), SEMGREP_BATCH)]
    return out + [([f], BIG_FILE_TIMEOUT) for f in big]


async def _semgrep_batch(ctx: ScanContext, configs: list[str], extra: list[str], home: Path,
                         batch: list[Path], timeout: int = SEMGREP_TIMEOUT, rule_timeout: int = RULE_TIMEOUT,
                         threshold: int = 3) -> dict[str, Any]:
    res = await run_tool(
        [
            "semgrep", "scan", *configs,
            "--json", "--quiet",
            "--metrics=off", "--disable-version-check", "--oss-only",
            "--no-git-ignore", "--x-ignore-semgrepignore-files", "--no-rewrite-rule-ids",
            "--max-target-bytes", str(ctx.options.max_file_bytes),
            "--timeout", str(rule_timeout), "--timeout-threshold", str(threshold),
            "--jobs", str(ctx.profile.semgrep_jobs),
            *extra,
            *[str(p) for p in batch],
        ],
        home=home,
        timeout=timeout,
    )
    if res.returncode not in (0, 1) or not res.stdout.strip():
        raise RuntimeError(f"semgrep terminou com código {res.returncode}: {res.stderr[-300:]}")
    return json.loads(res.stdout)


async def _semgrep_resilient(ctx: ScanContext, configs: list[str], extra: list[str], home: Path,
                             batch: list[Path], timeout: int = SEMGREP_TIMEOUT, **limits: int) -> dict[str, Any]:
    """Um lote do Semgrep que não se perde inteiro por causa de um arquivo.

    Se o Semgrep morrer (memória, por exemplo), o lote é dividido ao meio e repetido até isolar o arquivo, que
    fica marcado como não analisado; os outros seguem normalmente. Estouro de tempo não é repetido (repetir
    custaria o mesmo tempo de novo): os arquivos do lote ficam marcados.
    """
    try:
        return await _semgrep_batch(ctx, configs, extra, home, batch, timeout, **limits)
    except ToolTimeoutError as err:
        return _batch_failure(batch, "Tempo esgotado", str(err))
    except (RuntimeError, ValueError) as err:
        if len(batch) == 1:
            return _batch_failure(batch, "Falha do Semgrep", str(err))
        _LOGGER.warning("Semgrep falhou num lote de %d arquivos; dividindo para achar o arquivo: %s", len(batch),
                        str(err)[:200])
        half = len(batch) // 2
        first = await _semgrep_resilient(ctx, configs, extra, home, batch[:half], timeout, **limits)
        await ctx.pause()
        second = await _semgrep_resilient(ctx, configs, extra, home, batch[half:], timeout, **limits)
        return {"results": first.get("results", []) + second.get("results", []),
                "errors": first.get("errors", []) + second.get("errors", [])}


def _batch_failure(batch: list[Path], kind: str, message: str) -> dict[str, Any]:
    # Só a última linha útil: a mensagem do Semgrep traz um texto longo de ajuda.
    text = " ".join(message.split())[-200:]
    return {"results": [], "errors": [{"type": kind, "path": str(p), "message": text} for p in batch]}


# Sintaxe nova de tipos (PEP 695, Python 3.12+) que o analisador de Python do Semgrep nem sempre entende. É
# padrão nas integrações atuais (``type MinhaConfigEntry = ConfigEntry[...]``) e fazia o arquivo inteiro ficar
# sem análise. Numa cópia, a linha vira a forma antiga equivalente para a análise (sem mudar o número de
# linhas); os achados voltam para o arquivo original.
_BRACKETS = r"\[(?:[^\[\]\n]|\[[^\[\]\n]*\])*\]"  # [T, K: list[int]] (um nível de colchete dentro)
_NEW_SYNTAX = (
    (re.compile(r"^(\s*)type\s+(\w+)\s*(?:" + _BRACKETS + r")?\s*=", re.MULTILINE), r"\1\2 ="),
    (re.compile(r"^(\s*(?:async\s+)?def\s+\w+)\s*" + _BRACKETS + r"\s*\(", re.MULTILINE), r"\1("),
    (re.compile(r"^(\s*class\s+\w+)\s*" + _BRACKETS, re.MULTILINE), r"\1"),
)
# match/case (Python 3.10): na cópia, "match x:" vira "if x:" e cada "case padrão:" vira "if padrão:" (a guarda
# "if" vira "and" e o "as nome" sai). O corpo continua indentado igual, então segue sendo Python válido, e as
# regras enxergam o código dentro de cada caso.
_MATCH = re.compile(r"^(\s*)match\s+(?![=.,)\]:])(.*(?::\s*(?:#.*)?|[\[(]\s*))$")
_CASE = re.compile(r"^(\s*)case\s+(?![=.,)\]:])(.*):\s*(#.*)?$")


def _rewrite_match(text: str) -> str:
    out = []
    for line in text.split("\n"):
        if m := _MATCH.match(line):
            line = f"{m.group(1)}if {m.group(2)}"
        elif m := _CASE.match(line):
            pattern = re.sub(r"\s+as\s+\w+", "", m.group(2))
            pattern = re.sub(r"\s+if\s+", " and ", pattern, count=1)
            line = f"{m.group(1)}if {pattern}:"
        out.append(line)
    return "\n".join(out)


def rewrite_new_syntax(text: str) -> str | None:
    """Troca a sintaxe nova (tipos da PEP 695 e match/case) pela antiga; None se não havia nada para trocar."""
    out = text
    for pattern, repl in _NEW_SYNTAX:
        out = pattern.sub(repl, out)
    if re.search(r"^\s*match\s", out, re.MULTILINE):
        out = _rewrite_match(out)
    return out if out != text else None


def _unreadable(err: dict[str, Any]) -> bool:
    """O Semgrep não conseguiu abrir o arquivo (no HA acontece em parte dos .js de /config, mas o auditor lê)."""
    return "Permission denied" in str(err.get("mensagem") or "")


async def _retry_in_copies(ctx: ScanContext, configs: list[str], extra: list[str], home: Path,
                           files: list[Path], other: dict[str, dict[str, Any]], results: list[dict[str, Any]],
                           incomplete: dict[str, dict[str, Any]]) -> dict[str, str]:
    """Repete a análise numa cópia na pasta de trabalho: arquivos que o Semgrep não abriu e .py com a sintaxe nova
    de tipos (reescrita na forma antiga). Os achados voltam para o arquivo original; o que continuar com erro na
    cópia fica como estava.

    Devolve {original: cópia} dos que o Semgrep só lê na cópia e em que alguma regra estourou o tempo, para a nova
    tentativa com mais tempo. As outras cópias são apagadas aqui; estas, por quem chamou."""
    work = ctx.workdir / COPIES_DIR
    copies: dict[str, str] = {}
    for n, original in enumerate(files):
        unreadable = _unreadable(incomplete.get(str(original)) or {})
        try:
            data = original.read_bytes()
        except OSError:
            continue
        if original.suffix == ".py":
            try:
                rewritten = rewrite_new_syntax(data.decode("utf-8"))
            except UnicodeDecodeError:
                rewritten = None
            if rewritten is not None:
                data = rewritten.encode("utf-8")
            elif not unreadable:
                continue
        copy = work / str(n) / original.name
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_bytes(data)
        copies[str(copy)] = str(original)
    if not copies:
        return {}
    data: dict[str, Any] = {"results": [], "errors": []}
    for batch, timeout in _batches([Path(c) for c in copies]):
        await ctx.pause()
        part = await _semgrep_resilient(ctx, configs, extra, home, batch, timeout)
        data["results"] += part.get("results", [])
        data["errors"] += part.get("errors", [])
    errors: dict[str, dict[str, Any]] = {}
    not_time: dict[str, dict[str, Any]] = {}  # primeiro erro da cópia que não é estouro de tempo de regra
    slow: dict[str, str] = {}
    for err in data.get("errors", []):
        path = err.get("path") or (err.get("spans") or [{}])[0].get("file")
        if path not in copies:
            continue
        original = copies[path]
        errors.setdefault(original, _semgrep_error(err, path))
        if _rule_timeout(err):
            slow[original] = path
        else:
            not_time.setdefault(original, _semgrep_error(err, path))
    slow = {o: c for o, c in slow.items() if _unreadable(incomplete.get(o) or {})}
    for copy_path, original in copies.items():
        if original not in slow:
            shutil.rmtree(Path(copy_path).parent, ignore_errors=True)
    fixed = {original for original in copies.values() if original not in errors}
    # Os achados da cópia valem quando ela foi analisada por inteiro ou quando o original nem foi aberto.
    use = fixed | {o for o in copies.values() if _unreadable(incomplete.get(o) or {})}
    # Cópia de um arquivo que o Semgrep não abria: o erro que sobrar (de sintaxe, por exemplo) é o verdadeiro.
    for original, err in errors.items():
        if _unreadable(incomplete.get(original) or {}):
            incomplete[original] = err
            other.pop(original, None)  # era o "Permission denied" do original
            if original in not_time:
                other[original] = not_time[original]
    results[:] = [r for r in results if r.get("path") not in use]
    for r in data.get("results", []):
        original = copies.get(str(r.get("path")))
        if original in use:
            results.append({**r, "path": original})
    for original in fixed:
        incomplete.pop(original, None)
    if fixed:
        _LOGGER.info("Semgrep: %d arquivo(s) analisados numa cópia na pasta de trabalho", len(fixed))
    return slow


_ERROR_LINE = re.compile(r"\bat line \S*?:(\d+)\b")
_ERROR_PATH = re.compile(r"(?<=at line )\S*?:(?=\d+\b)")


def _semgrep_error(err: dict[str, Any], path: str | None = None) -> dict[str, Any]:
    """Tipo, linha e mensagem (curta) de um erro do Semgrep num arquivo; ``path`` sai da mensagem."""
    kind = err.get("type", "erro")
    if isinstance(kind, list):  # ["PartialParsing", [trechos]]
        kind = kind[0] if kind else "erro"
    spans = err.get("spans") or []
    if not spans and isinstance(err.get("type"), list) and len(err["type"]) > 1:
        spans = err["type"][1] or []
    line = (spans[0].get("start") or {}).get("line") if spans and isinstance(spans[0], dict) else None
    message = " ".join(str(err.get("message") or "").split())
    path = path or err.get("path")
    if path:
        # O caminho pode ter espaços e, numa cópia, é o da pasta temporária: sai inteiro da mensagem.
        if not isinstance(line, int) and (m := re.search(re.escape(str(path)) + r":(\d+)", message)):
            line = int(m.group(1))
        message = message.replace(f"at line {path}:", "at line ")
        message = re.sub(r"\s*\bon " + re.escape(str(path)) + r":?", "", message)
        message = " ".join(message.replace(str(path), "").split())
    if not isinstance(line, int) and (m := _ERROR_LINE.search(message)):
        line = int(m.group(1))
    # A mensagem traz o caminho completo do arquivo; o achado já mostra o arquivo.
    message = _ERROR_PATH.sub("", message)[:200]
    return {"tipo": str(kind), "linha": line if isinstance(line, int) else None, "mensagem": message}


class StaticAnalysisScanner:
    name = "analise_estatica"

    async def scan(self, ctx: ScanContext) -> list[Finding]:
        inv: Inventory = ctx.inventory()
        findings: list[Finding] = []
        semgrep_targets: list[Path] = []
        bandit_dirs: list[Path] = []

        for comp in inv.components:
            findings.extend(_symlink_findings(comp, inv))
            if comp.component_type == ComponentType.INTEGRATION and any(f.suffix == ".py" for f in comp.files):
                bandit_dirs.append(comp.path)
            for f in comp.files:
                if not f.name.endswith(PY_SUFFIXES + JS_SUFFIXES) or f.name.endswith(".d.ts"):
                    continue
                try:
                    size = f.stat().st_size
                except OSError:
                    continue
                if size > ctx.options.max_file_bytes:
                    findings.append(_big_file_finding(comp, inv, f, size, ctx.options.max_file_mb))
                    continue
                semgrep_targets.append(f)

        need = ctx.guard.min_free_mb / 2
        if semgrep_targets and (reason := await ctx.wait_resources(self.name, need)):
            findings.append(postponed("auditor", ComponentType.SYSTEM, "análise estática (Semgrep/Bandit)", reason))
            return findings
        ctx.set_progress(self.name, f"Semgrep em {len(semgrep_targets)} arquivos")
        try:
            sg = await self._semgrep(ctx, inv, semgrep_targets)
        except (RuntimeError, ValueError, OSError, ToolTimeoutError) as err:
            # Sem o Semgrep, o Bandit (e o resto da varredura) continua: antes a etapa inteira se perdia.
            _LOGGER.exception("Semgrep falhou; seguindo com o Bandit")
            sg = [_semgrep_failed(err)]
        await ctx.pause()
        ctx.set_progress(self.name, f"Bandit em {len(bandit_dirs)} integrações")
        with ctx.part("bandit"):
            bd = await self._bandit(ctx, inv, bandit_dirs)
        findings.extend(_merge_same_line(sg, bd))
        return findings

    # --- Semgrep ------------------------------------------------------------

    async def _semgrep(self, ctx: ScanContext, inv: Inventory, targets: list[Path]) -> list[Finding]:
        raw, incomplete = await run_semgrep(ctx, targets, PHASE1_RULE_DIRS)
        results = [f for f in (_from_semgrep(r, inv) for r in raw) if f]
        for path, err in incomplete.items():
            p = Path(path)
            comp = inv.owner_of(p)
            if comp:
                results.append(_incomplete_finding(comp, inv.rel(p), p, err, ctx.profile.semgrep_max_memory_mb,
                                                   ctx.options.max_file_mb))
        return results

    # --- Bandit -------------------------------------------------------------

    async def _bandit(self, ctx: ScanContext, inv: Inventory, dirs: list[Path]) -> list[Finding]:
        if not dirs:
            return []
        res = await run_tool(
            ["bandit", "-r", "-f", "json", "-q", "--skip", BANDIT_SKIP, "-x", "__pycache__", *[str(d) for d in dirs]],
            home=ctx.workdir / "bandit-home",
            timeout=BANDIT_TIMEOUT,
        )
        if res.returncode not in (0, 1) or not res.stdout.strip():
            raise RuntimeError(f"bandit terminou com código {res.returncode}: {res.stderr[-300:]}")
        data = json.loads(res.stdout)
        out = []
        for r in data.get("results", []):
            f = _from_bandit(r, inv)
            if f:
                out.append(f)
        return out


# --- Conversões ---------------------------------------------------------------


def _from_semgrep(r: dict[str, Any], inv: Inventory) -> Finding | None:
    path = Path(r["path"])
    comp = inv.owner_of(path)
    if comp is None:
        return None
    meta = (r.get("extra") or {}).get("metadata") or {}
    rule_id = _rule_id(r)
    start = r.get("start") or {}
    end = r.get("end") or {}
    if rule_id == TOKEN_RULE and _token_to_local_api(path, start.get("offset")):
        return _local_api_token(comp, inv.rel(path), path, start, end)
    note, note_en = _TEXT_NOTE if r.get("texto") else ("", "")
    return Finding(
        component=comp.name,
        component_type=comp.component_type,
        category=str(meta.get("categoria", "semgrep")),
        rule_id=rule_id,
        severity=SEVERITY_BY_LABEL.get(str(meta.get("severidade", "media")), Severity.MEDIUM),
        title=str(meta.get("titulo") or (r.get("extra") or {}).get("message") or rule_id),
        explanation=" ".join(str(meta.get("explicacao", "")).split()) + note,
        recommendation=" ".join(str(meta.get("recomendacao", "Revise o trecho.")).split()),
        en=en_text(
            str(meta.get("titulo_en") or (r.get("extra") or {}).get("message") or rule_id),
            " ".join(str(meta.get("explicacao_en", "")).split()) + note_en,
            " ".join(str(meta.get("recomendacao_en", "Review the snippet.")).split()),
        ) if meta.get("titulo_en") else None,
        file=inv.rel(path),
        line=start.get("line"),
        snippet=read_snippet(path, start.get("line"), end.get("line"), start.get("col"), end.get("col")),
        source="semgrep",
        extra={"texto": True} if r.get("texto") else {},
    )


_TEXT_NOTE = ((" Encontrado por busca de texto, porque o Semgrep não leu o arquivo por inteiro: pode ser um comentário ou "
               "outro uso inofensivo."),
              (" Found by text search, because Semgrep did not read the whole file: it may be a comment or another "
               "harmless use."))
TOKEN_RULE = "auditor.js.acesso-token-ha"
LOCAL_TOKEN_RULE = "auditor.js.token-api-local"
_TOKEN_WINDOW = 400  # bytes antes do token onde o fetch tem de estar
_LOCAL_FETCH = re.compile(r"fetch\(\s*[\"'`]/api/[^\"'`]*[\"'`$]")
_OTHER_DESTINATION = re.compile(r"https?:|wss?:|//[a-z0-9]|new\s+WebSocket|sendBeacon|XMLHttpRequest|\.src\s*=", re.IGNORECASE)


def _token_to_local_api(path: Path, offset: Any) -> bool:
    """O token aparece dentro de um ``fetch("/api/...")`` relativo: vai para o próprio Home Assistant.

    Olha só o trecho logo antes do token: o último ``fetch(`` dele precisa ser para ``/api/`` sem domínio, e entre
    esse fetch e o token não pode haver outro destino (http, WebSocket, imagem). Na dúvida, não é local.
    """
    if not isinstance(offset, int):
        return False
    try:
        with path.open("rb") as fh:
            fh.seek(max(0, offset - _TOKEN_WINDOW))
            before = fh.read(min(offset, _TOKEN_WINDOW)).decode("utf-8", errors="replace")
    except OSError:
        return False
    at = before.rfind("fetch(")
    if at < 0 or not _LOCAL_FETCH.match(before, at):
        return False
    return not _OTHER_DESTINATION.search(before, at + len("fetch("))


def _local_api_token(comp: Any, rel: str, path: Path, start: dict, end: dict) -> Finding:
    return Finding(
        component=comp.name,
        component_type=comp.component_type,
        category="acesso_sensivel",
        rule_id=LOCAL_TOKEN_RULE,
        severity=Severity.LOW,
        title="Token de acesso usado na API do próprio Home Assistant",
        explanation=("O código lê o token de acesso do usuário logado e o envia num fetch para /api/ do próprio "
                     "Home Assistant (endereço relativo, sem outro domínio). É o jeito de cards e painéis usarem "
                     "partes da API que a conexão \"hass\" não cobre, como enviar uma imagem."),
        recommendation="Nenhuma ação obrigatória; confira só que o restante do código não manda o token para fora.",
        en=en_text("Access token used on Home Assistant's own API",
                   "The code reads the logged-in user's access token and sends it in a fetch to Home Assistant's own "
                   "/api/ (relative address, no other domain). It is how cards and panels use parts of the API the "
                   "\"hass\" connection does not cover, such as uploading an image.",
                   "No action required; just check the rest of the code does not send the token elsewhere."),
        file=rel,
        line=start.get("line"),
        snippet=read_snippet(path, start.get("line"), end.get("line"), start.get("col"), end.get("col")),
        source="semgrep",
    )


def _semgrep_failed(err: Exception) -> Finding:
    detail = " ".join(f"{type(err).__name__}: {err}".split())[-300:]
    return Finding(
        component="auditor",
        component_type=ComponentType.SYSTEM,
        category="analise_incompleta",
        rule_id="auditor.semgrep-falhou",
        severity=Severity.MEDIUM,
        title="Análise de código do Semgrep não rodou",
        explanation=("O Semgrep falhou e os achados de código desta varredura vêm só do Bandit (Python) e das "
                     f"outras etapas. Integrações e cards podem parecer mais seguros do que são. Erro: {detail}"),
        recommendation="Veja o log do app e rode a varredura completa de novo; se repetir, abra uma issue.",
        en=en_text("Semgrep code analysis did not run",
                   "Semgrep failed and this scan's code findings come only from Bandit (Python) and the other steps. "
                   f"Integrations and cards may look safer than they are. Error: {detail}",
                   "Check the app log and run the full scan again; if it repeats, open an issue."),
        source="auditor",
        extra={"fingerprint_key": "semgrep-falhou", "chave_estavel": True},
    )


def _limits_note(kind: str, path: Path, memory_mb: int | None, limit_mb: int | None) -> tuple[str, str]:
    """Explicação para quem aumentou o limite de tamanho e mesmo assim vê o arquivo "só em parte"."""
    if kind not in ("Out of memory", "Tempo esgotado", "Timeout"):
        return "", ""
    size = _size(path) // 1024
    limit = f" de {limit_mb} MB" if limit_mb else ""
    limit_en = f" of {limit_mb} MB" if limit_mb else ""
    if kind == "Out of memory":
        cap = f"{memory_mb} MB" if memory_mb else "o teto"
        cap_en = f"{memory_mb} MB" if memory_mb else "the cap"
        return ((f" O arquivo ({size} KiB) passou no limite de tamanho{limit} e entrou na análise, mas o Semgrep "
                 f"precisou de mais memória que o teto dele nesta máquina ({cap}) e desistiu deste arquivo. "
                 "Aumentar o limite de tamanho não muda isso. O teto existe porque um arquivo assim já levou o "
                 "Semgrep a passar de 2 GB e derrubou a análise inteira."),
                (f" The file ({size} KiB) passed the size limit{limit_en} and entered the analysis, but Semgrep "
                 f"needed more memory than its cap on this machine ({cap_en}) and gave up on this file. Raising the "
                 "size limit does not change this. The cap exists because a file like this once took Semgrep past "
                 "2 GB and brought the whole analysis down."))
    return ((f" O arquivo ({size} KiB) passou no limite de tamanho{limit} e entrou na análise, mas uma regra passou "
             "do tempo máximo nele. Aumentar o limite de tamanho não muda isso; as outras regras rodaram."),
            (f" The file ({size} KiB) passed the size limit{limit_en} and entered the analysis, but one rule went "
             "over the time limit on it. Raising the size limit does not change this; the other rules ran."))


def _incomplete_finding(comp: Any, rel: str, path: Path, err: dict[str, Any], memory_mb: int | None = None,
                        limit_mb: int | None = None) -> Finding:
    kind, line, message = err["tipo"], err.get("linha"), err.get("mensagem") or ""
    note, note_en = _limits_note(kind, path, memory_mb, limit_mb)
    where = f" na linha {line}" if line else ""
    where_en = f" at line {line}" if line else ""
    bandit = (" O Bandit, que usa o analisador do próprio Python, continua analisando o arquivo."
              if path.suffix == ".py" else "")
    bandit_en = (" Bandit, which uses Python's own parser, still analyses the file." if path.suffix == ".py" else "")
    if seconds := err.get("nova_tentativa"):
        note += (f" Uma nova tentativa, com {seconds} s por regra, também não terminou; os achados da varredura "
                 "anterior neste arquivo continuam se o componente não mudou.")
        note_en += (f" A second attempt, with {seconds} s per rule, did not finish either; the previous scan's "
                    "findings in this file are kept if the component did not change.")
    elif err.get("sem_tempo") == "ocupado":
        note += (" A nova tentativa com mais tempo não rodou porque o sistema continuou ocupado; os que ficaram de "
                 "fora têm prioridade na próxima.")
        note_en += (" The second attempt with more time did not run because the system stayed busy; the files left "
                    "out go first next time.")
    elif err.get("sem_tempo"):
        note += " A nova tentativa com mais tempo não coube no tempo reservado para ela nesta varredura; os que ficaram de fora têm prioridade na próxima."
        note_en += " The second attempt with more time did not fit in the time set aside for it in this scan; the files left out go first next time."
    detail = f" Mensagem do Semgrep: {message}" if message else ""
    detail_en = f" Semgrep message: {message}" if message else ""
    if err.get("cego"):
        return _unread_finding(comp, rel, path, kind, line, note + detail, note_en + detail_en)
    return Finding(
        component=comp.name,
        component_type=comp.component_type,
        category="analise_incompleta",
        rule_id="auditor.analise-incompleta",
        severity=Severity.INFO,
        title="Arquivo analisado só em parte",
        explanation=(f"O Semgrep não conseguiu analisar o arquivo inteiro ({kind}{where}). É comum em scripts "
                     "minificados ou com sintaxe muito nova, mas também pode ser proposital para fugir da análise."
                     + note + bandit + detail),
        recommendation="Se o componente for pouco conhecido, revise este arquivo manualmente.",
        en=en_text("File only partially analysed",
                   f"Semgrep could not analyse the whole file ({kind}{where_en}). This is common in minified scripts "
                   "or with very new syntax, but it can also be deliberate to evade analysis." + note_en + bandit_en
                   + detail_en,
                   _MANUAL_REVIEW_EN),
        file=rel,
        line=line,
        snippet=read_snippet(path, line, line) if line else None,
        source="semgrep",
        # Identidade = o arquivo. O tipo do erro (Timeout, falta de memória, erro de sintaxe) muda de uma rodada
        # para outra conforme a carga da máquina; com ele na identidade, o mesmo achado aparecia como resolvido e novo.
        extra={"fingerprint_key": "incompleta", "chave_estavel": True, "erro": kind},
    )


def _unread_finding(comp: Any, rel: str, path: Path, kind: str, line: int | None, note: str, note_en: str) -> Finding:
    """Nenhuma regra do Semgrep viu o arquivo. Mesma regra e identidade do "só em parte": o tipo de erro varia."""
    return Finding(
        component=comp.name,
        component_type=comp.component_type,
        category="analise_incompleta",
        rule_id="auditor.analise-incompleta",
        severity=Severity.INFO,
        title="Arquivo não analisado pelo Semgrep",
        explanation=(f"O Semgrep não conseguiu ler o arquivo ({kind}), então as regras dele não viram nada aqui. O "
                     "auditor procurou os sinais principais por texto (eval, código remoto, decodificar e executar, "
                     "token do Home Assistant, destinos suspeitos), o que é menos preciso; o que achou aparece à parte. "
                     "Quase sempre é código válido que o Semgrep não entende, mas também pode ser proposital para fugir "
                     "da análise." + note),
        recommendation="Se o componente for pouco conhecido, revise este arquivo manualmente.",
        en=en_text("File not analysed by Semgrep",
                   f"Semgrep could not read the file ({kind}), so its rules saw nothing here. The auditor searched for "
                   "the main signs as text (eval, remote code, decode and run, Home Assistant token, suspicious "
                   "destinations), which is less precise; what it found is listed separately. It is almost always valid "
                   "code Semgrep does not understand, but it can also be deliberate to evade analysis." + note_en,
                   _MANUAL_REVIEW_EN),
        file=rel,
        line=line,
        snippet=read_snippet(path, line, line) if line else None,
        source="semgrep",
        extra={"fingerprint_key": "incompleta", "chave_estavel": True, "erro": kind, "cego": True},
    )


# Testes do Bandit cujo nível não combina com a busca por código malicioso (ex.: B324, md5/sha1 para gerar
# identificadores, é comum e inofensivo): nível fixo.
# B324: md5/sha1 para gerar identificadores. B104: qualquer texto "0.0.0.0", inclusive comparações e listas;
# abrir uma porta em todas as interfaces só às vezes é o caso.
# B701: autoescape do Jinja2 só protege HTML; nas integrações o Jinja monta templates do HA, não páginas.
# B413: o pycryptodome (mantido) usa o mesmo nome de pacote "Crypto" do pyCrypto antigo; a cifra fraca usada,
# quando houver, aparece à parte (B304/B305).
BANDIT_FIXED_SEVERITY = {"B324": Severity.LOW, "B104": Severity.LOW, "B701": Severity.LOW, "B413": Severity.LOW}


# B202 (tarfile.extractall sem filtro): é comum o caminho seguro (filter="data") com um "else" sem filtro só
# para Pythons antigos. O HA roda num Python que tem o filtro, então esse "else" nunca é usado.
_TAR_FILTER_GUARD = re.compile(r"\bdata_filter\b|\bfilter\s*=\s*[\"'](?:data|tar)[\"']")
_TAR_GUARD_LINES = 4


def _tar_fallback(path: Path, line: int | None) -> bool:
    """True se o extractall sem filtro (B202) está logo depois do mesmo extractall com filtro."""
    if not line:
        return False
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            text = fh.read().splitlines()
    except OSError:
        return False
    before = text[max(0, line - 1 - _TAR_GUARD_LINES):line - 1]
    return any(_TAR_FILTER_GUARD.search(t) for t in before)


# B506 (yaml.load): só é perigoso com um loader inseguro. O Bandit marca qualquer loader que não seja o
# SafeLoader, inclusive os do Home Assistant e loaders próprios derivados do seguro.
_UNSAFE_YAML_LOADER = re.compile(r"Loader\s*=\s*(?:\w+\.)*(?:Loader|UnsafeLoader|FullLoader)\b")
_ANY_YAML_LOADER = re.compile(r"\bLoader\s*=")


def _yaml_load_severity(code: str, severity: Severity) -> Severity:
    """B506: mantém a severidade sem loader (padrão antigo inseguro) ou com loader inseguro; senão, Baixa."""
    if not _ANY_YAML_LOADER.search(code) or _UNSAFE_YAML_LOADER.search(code):
        return severity
    return Severity.LOW


def _bandit_severity(sev: str, conf: str, test_id: str = "") -> Severity:
    if test_id in BANDIT_FIXED_SEVERITY:
        return BANDIT_FIXED_SEVERITY[test_id]
    sev, conf = sev.upper(), conf.upper()
    if sev == "HIGH":
        return Severity.HIGH if conf == "HIGH" else Severity.MEDIUM
    if sev == "MEDIUM":
        return Severity.MEDIUM if conf in ("HIGH", "MEDIUM") else Severity.LOW
    return Severity.LOW


def _from_bandit(r: dict[str, Any], inv: Inventory) -> Finding | None:
    path = Path(r["filename"])
    comp = inv.owner_of(path)
    if comp is None:
        return None
    test_id = str(r.get("test_id", ""))
    category, title, explanation = _BANDIT_INFO.get(
        test_id,
        ("bandit", str(r.get("test_name", test_id)).replace("_", " "),
         f"O Bandit sinalizou: {r.get('issue_text', '')} (texto original em inglês)."),
    )
    title_en, explanation_en = _BANDIT_EN.get(
        test_id,
        (str(r.get("test_name", test_id)).replace("_", " "), f"Bandit reported: {r.get('issue_text', '')}"),
    )
    line = r.get("line_number")
    line_range = r.get("line_range") or [line]
    snippet = read_snippet(path, line, max(line_range) if line_range else line)
    severity = _bandit_severity(str(r.get("issue_severity", "LOW")), str(r.get("issue_confidence", "LOW")), test_id)
    if test_id == "B506":
        severity = _yaml_load_severity(str(r.get("code") or snippet or ""), severity)
    elif test_id == "B202" and _tar_fallback(path, line):
        severity = Severity.LOW
    return Finding(
        component=comp.name,
        component_type=comp.component_type,
        category=category,
        rule_id=f"bandit.{test_id}",
        severity=severity,
        title=title,
        explanation=explanation,
        recommendation="Leia o trecho e confirme se o uso é seguro neste contexto.",
        en=en_text(title_en, explanation_en, _BANDIT_RECOMMENDATION_EN),
        file=inv.rel(path),
        line=line,
        snippet=snippet,
        source="bandit",
        extra={"bandit_cwe": (r.get("issue_cwe") or {}).get("id")},
    )


def _merge_same_line(semgrep: list[Finding], bandit: list[Finding]) -> list[Finding]:
    """Remove redundâncias na mesma linha.

    - regra genérica do Semgrep some se houver regra específica igual ou mais grave;
    - achado do Bandit é absorvido por achado do Semgrep igual ou mais grave
      (a fonte "bandit" é registrada no achado que ficou).
    """
    by_line: dict[tuple[str, str | None, int | None], list[Finding]] = defaultdict(list)
    for f in semgrep:
        by_line[(f.component, f.file, f.line)].append(f)
    kept: list[Finding] = []
    for f in semgrep:
        if f.rule_id in GENERIC_RULES and f.line is not None:
            if any(
                o is not f and o.rule_id not in GENERIC_RULES and o.severity >= f.severity
                for o in by_line[(f.component, f.file, f.line)]
            ):
                continue
        kept.append(f)
    kept_by_line: dict[tuple, list[Finding]] = defaultdict(list)
    for f in kept:
        kept_by_line[(f.component, f.file, f.line)].append(f)
    for b in bandit:
        peers = [o for o in kept_by_line.get((b.component, b.file, b.line), []) if o.severity >= b.severity]
        if peers:
            top = max(peers, key=lambda o: o.severity)
            top.extra["sources"] = sorted(set(top.extra.get("sources", [top.source])) | {"bandit"})
            continue
        kept.append(b)
    return kept


def _symlink_findings(comp: Component, inv: Inventory) -> list[Finding]:
    return [
        Finding(
            component=comp.name,
            component_type=comp.component_type,
            category="link_simbolico",
            rule_id="auditor.link-simbolico",
            severity=Severity.LOW,
            title="Link simbólico dentro do componente",
            explanation=(
                "Links simbólicos não são seguidos pela análise. Um link pode apontar para "
                "arquivos sensíveis (como o secrets.yaml) ou para código fora do componente."
            ),
            recommendation="Confira para onde o link aponta.",
            en=en_text(
                "Symbolic link inside the component",
                "Symbolic links are not followed by the analysis. A link can point to sensitive files (such as "
                "secrets.yaml) or to code outside the component.",
                "Check where the link points to.",
            ),
            file=f"{comp.rel_path}/{link}",
            source="auditor",
        )
        for link in comp.symlinks
    ]


def _big_file_finding(comp: Component, inv: Inventory, path: Path, size: int, limit_mb: int = 6) -> Finding:
    return Finding(
        component=comp.name,
        component_type=comp.component_type,
        category="analise_incompleta",
        rule_id="auditor.arquivo-grande",
        severity=Severity.INFO,
        title="Arquivo grande não analisado",
        explanation=(f"O arquivo tem {size // 1024} KiB, acima do limite de análise estática ({limit_mb} MB, opção "
                     "limite_arquivo_mb)."),
        recommendation=("Se o componente for pouco conhecido, revise este arquivo manualmente ou aumente o limite "
                        "nas opções do app (a varredura fica mais lenta e usa mais memória)."),
        en=en_text("Large file not analysed",
                   f"The file is {size // 1024} KiB, above the static analysis limit ({limit_mb} MB, option "
                   "limite_arquivo_mb).",
                   "If the component is not well known, review this file manually or raise the limit in the app "
                   "options (the scan gets slower and uses more memory)."),
        file=inv.rel(path),
        source="auditor",
    )


_MAX_LINES = 6
_MAX_LINE_CHARS = 240


def read_snippet(
    path: Path,
    start: int | None,
    end: int | None = None,
    start_col: int | None = None,
    end_col: int | None = None,
) -> str | None:
    """Lê o trecho do próprio arquivo (o Semgrep OSS não devolve as linhas no JSON).

    Em linhas enormes (código minificado), recorta uma janela em volta do achado.
    """
    if not start:
        return None
    end = end or start
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            lines = []
            for n, text in enumerate(fh, start=1):
                if n > end or n >= start + _MAX_LINES:
                    break
                if n >= start:
                    lines.append(text.rstrip("\n"))
    except OSError:
        return None
    out = []
    for i, text in enumerate(lines):
        if len(text) > _MAX_LINE_CHARS:
            col = (start_col or 1) - 1 if i == 0 else 0
            # Coluna além do fim da linha: o arquivo mudou depois da análise (ex.: atualização no meio da
            # varredura). Sem o limite, o recorte saía vazio ("…") e mudava a identidade do achado.
            left = max(0, min(col - 60, len(text) - _MAX_LINE_CHARS))
            right = left + _MAX_LINE_CHARS
            text = ("…" if left else "") + text[left:right] + ("…" if right < len(text) else "")
        out.append(text)
    return "\n".join(out) or None

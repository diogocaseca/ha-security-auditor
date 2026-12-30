"""Nova tentativa do Semgrep nos arquivos em que uma regra estourou o tempo, e a nota "igual à release oficial"."""

from __future__ import annotations

import json
from pathlib import Path

from auditor.engine import _note_official
from auditor.models import Severity
from auditor.resources import Profile
from auditor.scanners import static as static_mod
from auditor.scanners.static import _incomplete_finding
from auditor.tools import ToolResult

from .conftest import make_finding
from .test_protecoes import _ctx


def _timeout(path: Path, rule: str = "auditor.js.eval-dinamico") -> dict:
    return {"type": "Timeout", "rule_id": rule, "path": str(path), "message": f"Timeout when running {rule}"}


def _hit(path: Path, line: int = 1, offset: int = 0) -> dict:
    return {"check_id": "auditor.js.eval-dinamico", "path": str(path), "start": {"line": line, "offset": offset},
            "end": {"line": line}}


def _rule_timeout(args: list[str]) -> int:
    return int(args[args.index("--timeout") + 1])


async def test_timed_out_rule_gets_a_second_attempt(tmp_path, monkeypatch):
    card, other, fine = tmp_path / "card.js", tmp_path / "outro.js", tmp_path / "ok.js"
    fine2 = tmp_path / "parcial.js"
    for f in (card, other, fine, fine2):
        f.write_text("eval(x)\n")
    calls: list[tuple[list[str], int, str]] = []

    async def fake_run_tool(args, **kw):
        files = [a for a in args if a.endswith(".js")]
        calls.append((files, _rule_timeout(args), args[args.index("--timeout-threshold") + 1]))
        if _rule_timeout(args) == static_mod.RULE_TIMEOUT:  # primeira passada
            partial = {"type": ["PartialParsing", [{"path": str(other), "start": {"line": 3}}]],
                       "path": str(other), "message": "x"}
            return ToolResult(1, json.dumps({"results": [_hit(fine)],
                                             "errors": [_timeout(card), partial, _timeout(other),
                                                        _timeout(fine2)]}), "")
        (f,) = files  # nova tentativa: um arquivo por vez, sem limite de estouros
        errors = []
        if Path(f).name == fine2.name:  # a nova tentativa termina, mas revela um erro de sintaxe que a primeira não mostrou
            errors = [{"type": ["PartialParsing", [{"path": f, "start": {"line": 7}}]], "path": f, "message": "y"}]
        return ToolResult(1, json.dumps({"results": [_hit(Path(f))], "errors": errors}), "")

    monkeypatch.setattr(static_mod, "run_tool", fake_run_tool)
    results, incomplete = await static_mod.run_semgrep(_ctx(tmp_path), [card, other, fine, fine2],
                                                       ("javascript",))
    retries = [c for c in calls if c[1] == static_mod.RETRY_RULE_TIMEOUT]
    assert sorted(Path(c[0][0]).name for c in retries) == sorted([card.name, other.name, fine2.name])
    assert not {c[0][0] for c in retries} & {str(card), str(other), str(fine2)}  # sempre numa cópia
    assert all(c[2] == str(static_mod.RETRY_THRESHOLD) for c in retries)
    assert str(card) not in incomplete  # terminou: deixa de ser "analisado só em parte"
    assert incomplete[str(other)]["tipo"] == "PartialParsing"  # o erro de sintaxe continua
    assert incomplete[str(fine2)]["tipo"] == "PartialParsing" and incomplete[str(fine2)]["linha"] == 7
    assert sorted(r["path"] for r in results) == sorted([str(card), str(other), str(fine), str(fine2)])


async def test_second_attempt_that_still_times_out_says_so(tmp_path, monkeypatch):
    card = tmp_path / "card.js"
    card.write_text("eval(x)\n")

    async def fake_run_tool(args, **kw):
        return ToolResult(1, json.dumps({"results": [_hit(card)], "errors": [_timeout(card)]}), "")

    monkeypatch.setattr(static_mod, "run_tool", fake_run_tool)
    results, incomplete = await static_mod.run_semgrep(_ctx(tmp_path), [card], ("javascript",))
    assert len(results) == 1  # o mesmo resultado das duas passadas não se repete
    err = incomplete[str(card)]
    assert err["tipo"] == "Timeout" and err["nova_tentativa"] == static_mod.RETRY_RULE_TIMEOUT
    comp = type("C", (), {"name": "card", "component_type": "frontend"})
    f = _incomplete_finding(comp, "www/community/card/card.js", card, err)
    assert "nova tentativa, com 120 s por regra" in f.explanation and "120 s per rule" in f.en["explanation"]


async def test_second_attempt_respects_the_time_budget(tmp_path, monkeypatch):
    files = [tmp_path / f"f{n}.js" for n in range(3)]
    for n, f in enumerate(files):
        f.write_text("eval(x)\n" * (n + 1))
    retried: list[str] = []

    async def fake_run_tool(args, **kw):
        targets = [a for a in args if a.endswith(".js")]
        if _rule_timeout(args) == static_mod.RETRY_RULE_TIMEOUT:
            retried.extend(targets)
            clock[0] = static_mod.RETRY_BUDGET
            return ToolResult(1, json.dumps({"results": [], "errors": []}), "")
        return ToolResult(1, json.dumps({"results": [], "errors": [_timeout(Path(t)) for t in targets]}), "")

    clock = [0.0]
    monkeypatch.setattr(static_mod, "_now", lambda: clock[0])
    monkeypatch.setattr(static_mod, "run_tool", fake_run_tool)
    _, incomplete = await static_mod.run_semgrep(_ctx(tmp_path), files, ("javascript",))
    assert [Path(r).name for r in retried] == ["f0.js"]  # o menor primeiro; depois o orçamento acabou
    assert str(files[0]) not in incomplete
    assert all(incomplete[str(f)].get("sem_tempo") for f in files[1:])
    comp = type("C", (), {"name": "c", "component_type": "frontend"})
    f = _incomplete_finding(comp, "www/community/c/f1.js", files[1], incomplete[str(files[1])])
    assert "não coube no tempo reservado" in f.explanation


async def test_queue_rotates_between_scans(tmp_path, monkeypatch):
    # 24/12: doom e home-feed-card, os menores, falhavam em toda varredura e 24 componentes nunca tinham vez.
    files = [tmp_path / f"f{n}.js" for n in range(3)]
    for n, f in enumerate(files):
        f.write_text("eval(x)\n" * (n + 1))
    retried: list[str] = []
    limits: list[int] = []
    clock = [0.0]

    async def fake_run_tool(args, **kw):
        targets = [Path(a) for a in args if a.endswith(".js")]
        if _rule_timeout(args) == static_mod.RETRY_RULE_TIMEOUT:
            retried.append(targets[0].name)
            limits.append(kw["timeout"])
            clock[0] += static_mod.RETRY_BUDGET - 1  # um arquivo só gasta o orçamento
        return ToolResult(1, json.dumps({"results": [], "errors": [_timeout(t) for t in targets]}), "")

    wall = [1_800_000_000.0]
    monkeypatch.setattr(static_mod, "_now", lambda: clock[0])
    monkeypatch.setattr(static_mod.time, "time", lambda: wall[0])
    monkeypatch.setattr(static_mod, "run_tool", fake_run_tool)
    ctx = _ctx(tmp_path)

    async def scan():
        wall[0] += 86400
        await static_mod.run_semgrep(ctx, files, ("javascript",))

    for _ in range(4):
        await scan()
    assert retried == ["f0.js", "f1.js", "f2.js", "f0.js"]  # cada um tem sua vez
    assert set(limits) == {static_mod.RETRY_FILE_TIMEOUT}
    files[2].write_text("eval(novo)\n" * 9)  # atualizado: volta para a frente
    await scan()
    assert retried[-1] == "f2.js"
    (ctx.paths.cache_dir / static_mod.RETRY_STATE).write_text("{quebrado")  # estado ilegível: recomeça
    await scan()
    assert retried[-1] == "f0.js"


async def test_finished_file_is_reused_until_it_or_the_rules_change(tmp_path, monkeypatch):
    done, slow = tmp_path / "a.js", tmp_path / "b.js"
    done.write_text("eval(segredo_do_arquivo)\n")
    slow.write_text("eval(x)\n" * 5)
    calls: list[tuple[str, int]] = []

    async def fake_run_tool(args, **kw):
        targets = [Path(a) for a in args if a.endswith(".js")]
        limit = _rule_timeout(args)
        calls.extend((t.name, limit) for t in targets)
        if limit == static_mod.RETRY_RULE_TIMEOUT and targets[0].name == done.name:
            hit = {**_hit(done, line=1, offset=3), "extra": {"lines": "eval(segredo_do_arquivo)",
                                                          "metadata": {"titulo": "Eval"}}}
            partial = {"type": ["PartialParsing", [{"path": str(done), "start": {"line": 9}}]], "path": str(done),
                       "message": "y"}
            return ToolResult(1, json.dumps({"results": [hit], "errors": [partial]}), "")
        return ToolResult(1, json.dumps({"results": [], "errors": [_timeout(t) for t in targets]}), "")

    monkeypatch.setattr(static_mod, "run_tool", fake_run_tool)

    async def scan(ctx):
        calls.clear()
        results, incomplete = await static_mod.run_semgrep(ctx, [done, slow], ("javascript",))
        assert [(r["path"], r["start"]["offset"], r["extra"]["metadata"]["titulo"]) for r in results
                if not r.get("texto")] == [(str(done), 3, "Eval")]
        assert incomplete[str(done)]["tipo"] == "PartialParsing" and incomplete[str(done)]["linha"] == 9
        assert incomplete[str(slow)]["nova_tentativa"] == static_mod.RETRY_RULE_TIMEOUT
        return ctx.details["nova_tentativa"]

    first = await scan(_ctx(tmp_path))
    assert (first["na_fila"], first["tentados"], first["terminaram"], first["reaproveitados"]) == (2, 2, 1, 0)
    state = _ctx(tmp_path).paths.cache_dir / static_mod.RETRY_STATE
    assert "segredo_do_arquivo" not in state.read_text()  # nenhum trecho do arquivo é guardado
    second = await scan(_ctx(tmp_path))
    assert "a.js" not in {name for name, _ in calls}  # nem na primeira passada
    assert (second["na_fila"], second["terminaram"], second["reaproveitados"]) == (1, 0, 1)
    done.write_text("eval(outro)\n")  # mudou: roda de novo
    assert (await scan(_ctx(tmp_path)))["reaproveitados"] == 0
    monkeypatch.setattr(static_mod, "version", lambda name: "9.9")  # outro Semgrep: o guardado não vale
    assert (await scan(_ctx(tmp_path)))["reaproveitados"] == 0


async def test_each_part_of_the_step_is_timed(tmp_path, monkeypatch):
    card = tmp_path / "a.js"
    card.write_text("eval(x)\n")
    clock = [0.0]

    async def fake_run_tool(args, **kw):
        retry = _rule_timeout(args) == static_mod.RETRY_RULE_TIMEOUT
        clock[0] += 100 if retry else 30
        return ToolResult(1, json.dumps({"results": [], "errors": [] if retry else [_timeout(card)]}), "")

    monkeypatch.setattr(static_mod, "run_tool", fake_run_tool)
    monkeypatch.setattr(static_mod.time, "monotonic", lambda: clock[0])
    ctx = _ctx(tmp_path)
    with ctx.step("analise_estatica"):
        await static_mod.run_semgrep(ctx, [card], ("javascript",))
        clock[0] += 5
    assert ctx.details["etapas"] == [{"etapa": "analise_estatica", "segundos": 135,
                                      "partes": {"semgrep_lotes": 30, "semgrep_tentativa": 100}}]


async def test_out_of_memory_is_not_stored_as_finished(tmp_path, monkeypatch):
    card = tmp_path / "a.js"
    card.write_text("eval(x)\n")

    async def fake_run_tool(args, **kw):
        err = _timeout(card)
        if _rule_timeout(args) == static_mod.RETRY_RULE_TIMEOUT:
            err = {"type": "Out of memory", "path": str(card), "message": "m"}
        return ToolResult(1, json.dumps({"results": [], "errors": [err]}), "")

    monkeypatch.setattr(static_mod, "run_tool", fake_run_tool)
    for _ in range(2):
        ctx = _ctx(tmp_path)
        _, incomplete = await static_mod.run_semgrep(ctx, [card], ("javascript",))
        assert incomplete[str(card)]["tipo"] == "Out of memory"
        assert ctx.details["nova_tentativa"]["reaproveitados"] == 0


async def test_waiting_for_the_system_does_not_use_the_budget(tmp_path, monkeypatch):
    files = [tmp_path / f"f{n}.js" for n in range(3)]
    for n, f in enumerate(files):
        f.write_text("eval(x)\n" * (n + 1))
    clock = [0.0]
    waits = iter([static_mod.RETRY_BUDGET_LIGHT - 1, 0, 0, "ocupado"])
    ctx = _ctx(tmp_path, profile=Profile(light=True))

    async def wait(label, need_mb=None):
        w = next(waits)
        if isinstance(w, str):
            return w
        clock[0] += w
        return None

    async def fake_run_tool(args, **kw):
        targets = [Path(a) for a in args if a.endswith(".js")]
        errors = [] if _rule_timeout(args) == static_mod.RETRY_RULE_TIMEOUT else [_timeout(t) for t in targets]
        return ToolResult(1, json.dumps({"results": [], "errors": errors}), "")

    async def no_pause():
        return None

    monkeypatch.setattr(ctx, "wait_resources", wait)
    monkeypatch.setattr(ctx, "pause", no_pause)
    monkeypatch.setattr(static_mod, "_now", lambda: clock[0])
    monkeypatch.setattr(static_mod, "run_tool", fake_run_tool)
    _, incomplete = await static_mod.run_semgrep(ctx, files, ("javascript",))
    assert incomplete == {} and ctx.details["nova_tentativa"]["terminaram"] == 3
    assert ctx.details["nova_tentativa"]["segundos"] == 0
    for f in files:
        f.write_text("eval(y)\n" + f.read_text())
    _, incomplete = await static_mod.run_semgrep(ctx, files, ("javascript",))
    assert {e["sem_tempo"] for e in incomplete.values()} == {"ocupado"}
    comp = type("C", (), {"name": "c", "component_type": "frontend"})
    f = _incomplete_finding(comp, "x/f0.js", files[0], incomplete[str(files[0])])
    assert "o sistema continuou ocupado" in f.explanation and "stayed busy" in f.en["explanation"]


async def test_file_read_in_a_copy_also_gets_the_second_attempt(tmp_path, monkeypatch):
    # No HA o Semgrep não abre parte dos .js; a análise é numa cópia, e o estouro de tempo dela ficava sem nova
    # tentativa (22/12: 18 de 26 componentes).
    done, slow, late, synt = (tmp_path / f"{n}.js" for n in ("a", "b", "c", "d"))
    for n, f in enumerate((done, slow, late, synt)):
        f.write_text("eval(x)\n" * (n + 1))
    ctx = _ctx(tmp_path)
    copies = ctx.workdir / static_mod.COPIES_DIR
    retried: list[str] = []

    async def fake_run_tool(args, **kw):
        targets = [Path(a) for a in args if a.endswith(".js")]
        if _rule_timeout(args) == static_mod.RETRY_RULE_TIMEOUT:
            (t,) = targets
            assert t.is_relative_to(copies) and t.read_text().startswith("eval")  # a cópia ainda existe
            retried.append(t.name)
            return ToolResult(1, json.dumps({"results": [_hit(t)], "errors": [_timeout(t)] if t.name == "b.js"
                                             else []}), "")
        if not targets[0].is_relative_to(copies):
            return ToolResult(1, json.dumps({"results": [], "errors": [
                {"type": "Other syntax error", "path": str(t), "message": "Permission denied"} for t in targets]}), "")
        partial = [{"type": ["PartialParsing", []], "path": str(t), "message": "z"} for t in targets
                   if t.name == "d.js"]
        return ToolResult(1, json.dumps({"results": [], "errors": [_timeout(t) for t in targets] + partial}), "")

    monkeypatch.setattr(static_mod, "_now", lambda: 0.0)
    monkeypatch.setattr(static_mod, "run_tool", fake_run_tool)
    results, incomplete = await static_mod.run_semgrep(ctx, [done, slow, late, synt], ("javascript",))
    assert retried == ["a.js", "b.js", "c.js", "d.js"]
    assert sorted(r["path"] for r in results) == sorted(map(str, (done, slow, late, synt)))  # caminho original
    assert set(incomplete) == {str(slow), str(synt)}
    assert incomplete[str(slow)]["nova_tentativa"] == static_mod.RETRY_RULE_TIMEOUT
    assert incomplete[str(synt)]["tipo"] == "PartialParsing"  # não volta o "Permission denied" do original
    assert not copies.exists()


def _incomplete(files: list[str]):
    f = make_finding(component="card", rule_id="auditor.analise-incompleta", severity=Severity.INFO, file=files[0],
                     snippet=None, explanation="O Semgrep não conseguiu analisar o arquivo inteiro (Timeout).",
                     extra={"fingerprint_key": "incompleta", "chave_estavel": True})
    if len(files) > 1:
        f.extra["arquivos"] = files
    return f


def test_note_when_the_file_is_identical_to_the_official_release():
    same = _incomplete(["www/community/card/card.js"])
    mixed = _incomplete(["www/community/card/a.js", "www/community/card/b.js"])
    unknown = _incomplete(["www/community/card/c.js"])
    before = same.fingerprint
    official = {"www/community/card/card.js", "www/community/card/a.js"}
    _note_official([same, mixed, unknown], official)
    assert "igual ao publicado pelo autor na release oficial" in same.explanation
    assert same.severity == Severity.INFO and same.fingerprint == before
    assert "1 são iguais aos da release oficial" in mixed.explanation and "os outros: b.js" in mixed.explanation
    assert "release oficial" not in unknown.explanation
    _note_official([same], official)  # não repete a nota
    assert same.explanation.count("release oficial") == 1


async def test_file_that_times_out_and_cannot_be_opened_uses_the_copy(tmp_path, monkeypatch):
    """Uma regra estoura e outra não abre o arquivo: a nova tentativa tem de ler a cópia, não o original."""
    card = tmp_path / "a.js"
    card.write_text("eval(x)\n")
    denied = {"type": "Other syntax error", "path": str(card), "message": "Unix_error: Permission denied open"}
    calls = []

    async def fake_run_tool(args, **kw):
        calls.append((args[-1], _rule_timeout(args)))
        if args[-1] == str(card):
            return ToolResult(1, json.dumps({"results": [], "errors": [_timeout(card), denied]}), "")
        if _rule_timeout(args) != static_mod.RETRY_RULE_TIMEOUT:
            return ToolResult(1, json.dumps({"results": [], "errors": [_timeout(Path(args[-1]))]}), "")
        hit = {"path": args[-1], "check_id": "auditor.js.eval-dinamico", "start": {"line": 1, "offset": 0}}
        return ToolResult(1, json.dumps({"results": [hit], "errors": []}), "")

    monkeypatch.setattr(static_mod, "run_tool", fake_run_tool)
    ctx = _ctx(tmp_path)
    results, incomplete = await static_mod.run_semgrep(ctx, [card], ("javascript",))
    assert [r["path"] for r in results] == [str(card)] and not incomplete
    assert [c[0] == str(card) for c in calls] == [True, False, False]
    assert ctx.details["nova_tentativa"]["terminaram"] == 1


async def test_permission_error_only_in_the_second_attempt_is_avoided_with_a_copy(tmp_path, monkeypatch):
    """Na primeira passada só o tempo estoura; o original não abriria na nova tentativa, a cópia abre."""
    card = tmp_path / "a.js"
    card.write_text("eval(x)\n")

    async def fake_run_tool(args, **kw):
        if _rule_timeout(args) != static_mod.RETRY_RULE_TIMEOUT:
            return ToolResult(1, json.dumps({"results": [], "errors": [_timeout(card)]}), "")
        errors = [{"type": "Other syntax error", "path": args[-1], "message": "Unix_error: Permission denied open"}]
        assert Path(args[-1]).read_text() == card.read_text()
        return ToolResult(1, json.dumps({"results": [], "errors": errors if args[-1] == str(card) else []}), "")

    monkeypatch.setattr(static_mod, "run_tool", fake_run_tool)
    ctx = _ctx(tmp_path)
    _, incomplete = await static_mod.run_semgrep(ctx, [card], ("javascript",))
    assert not incomplete and ctx.details["nova_tentativa"]["terminaram"] == 1
    assert not (ctx.workdir / static_mod.COPIES_DIR).exists()


async def test_unopened_file_is_not_finished_nor_reused(tmp_path, monkeypatch):
    card = tmp_path / "a.js"
    card.write_text("eval(x)\n")
    denied = {"type": "Other syntax error", "path": str(card), "message": "Unix_error: Permission denied open"}

    async def fake_run_tool(args, **kw):
        retry = _rule_timeout(args) == static_mod.RETRY_RULE_TIMEOUT
        return ToolResult(1, json.dumps({"results": [], "errors": [denied if retry else _timeout(card)]}), "")

    monkeypatch.setattr(static_mod, "run_tool", fake_run_tool)
    ctx = _ctx(tmp_path)
    _, incomplete = await static_mod.run_semgrep(ctx, [card], ("javascript",))
    assert "Permission denied" in incomplete[str(card)]["mensagem"]
    assert ctx.details["nova_tentativa"]["terminaram"] == 0
    # Guardado como terminado por uma versão anterior: não é reaproveitado.
    entry = {"regras": "k", "tamanho": card.stat().st_size, "resultados": [],
             "erro": {"tipo": "Other syntax error", "linha": 1, "mensagem": "Unix_error: Permission denied open"}}
    todo, reused = static_mod._reuse_finished([card], {static_mod._digest(card): entry}, "k", [], {})
    assert (todo, reused) == ([card], 0)

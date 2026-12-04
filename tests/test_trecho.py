"""Recorte do trecho em linhas enormes (código minificado)."""

from __future__ import annotations

from auditor.scanners.static import _MAX_LINE_CHARS, read_snippet


def test_window_around_column(tmp_path):
    f = tmp_path / "a.js"
    f.write_text("x" * 1000 + "eval(code)" + "y" * 1000 + "\n")
    out = read_snippet(f, 1, start_col=1001)
    assert out.startswith("…") and out.endswith("…") and "eval(code)" in out


def test_column_past_end_of_line_keeps_the_tail(tmp_path):
    # O arquivo mudou depois da análise (atualização no meio da varredura): a coluna do Semgrep passa do
    # fim da linha. Antes o trecho saía só "…".
    f = tmp_path / "a.js"
    f.write_text("a" * 500 + "fim\n")
    out = read_snippet(f, 1, start_col=5000)
    assert out.startswith("…") and out.endswith("fim")
    assert len(out) == _MAX_LINE_CHARS + 1


def test_addon_source_ref_is_not_part_of_the_identity():
    # Depois de atualizar o add-on, o mesmo achado do código-fonte não pode aparecer como resolvido e novo.
    from .conftest import make_finding

    old = make_finding(component="esphome", file="esphome/home-assistant-addon@2026.11.1:esphome/config.yaml")
    new = make_finding(component="esphome", file="esphome/home-assistant-addon@2026.11.2:esphome/config.yaml")
    other = make_finding(component="esphome", file="esphome/home-assistant-addon@2026.11.2:esphome/build.yaml")
    assert old.fingerprint == new.fingerprint != other.fingerprint
    # Imagens ("registro/imagem:versão") continuam com a versão: imagem nova é outro conjunto de CVEs.
    img1 = make_finding(component="esphome", file="ghcr.io/esphome/esphome-hassio:2026.11.1")
    img2 = make_finding(component="esphome", file="ghcr.io/esphome/esphome-hassio:2026.11.2")
    assert img1.fingerprint != img2.fingerprint


def test_ignore_entry_with_the_old_identity_still_applies():
    import hashlib

    from auditor.allowlist import entry_matches
    from auditor.config import AllowlistEntry

    from .conftest import make_finding

    f = make_finding(component="esphome", file="esphome/home-assistant-addon@2026.11.2:esphome/config.yaml")
    legacy = f._identity(f.file)
    assert legacy != f.fingerprint and len(legacy) == len(hashlib.sha256().hexdigest()[:24])
    assert entry_matches(AllowlistEntry(component="*", rule="*", reason="x", fingerprint=legacy), f)
    assert entry_matches(AllowlistEntry(component="*", rule="*", reason="x", fingerprints=frozenset({legacy})), f)
    assert not entry_matches(AllowlistEntry(component="*", rule="*", reason="x", fingerprint="0" * 24), f)


def test_incomplete_analysis_identity_ignores_the_error_type(tmp_path):
    # Timeout numa rodada, falta de memória na outra: é o mesmo arquivo analisado só em parte.
    from auditor.scanners.static import _incomplete_finding

    card = tmp_path / "card.js"
    card.write_text("x\n" * 20)
    comp = type("C", (), {"name": "ha-diorama", "component_type": "frontend"})
    rel = "www/community/ha-diorama/card.js"
    errors = [{"tipo": "Timeout", "linha": None, "mensagem": ""},
              {"tipo": "Out of memory", "linha": 1, "mensagem": ""},
              {"tipo": "PartialParsing", "linha": 14, "mensagem": ""}]
    prints = {_incomplete_finding(comp, rel, card, e).fingerprint for e in errors}
    assert len(prints) == 1
    assert _incomplete_finding(comp, "www/community/ha-diorama/outro.js", card, errors[0]).fingerprint not in prints

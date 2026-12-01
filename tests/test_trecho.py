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

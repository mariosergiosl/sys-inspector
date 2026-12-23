# ==============================================================================
# FILE: tests/test_titulos_das_deteccoes_no_idioma.py
# DESCRIPTION: [F-509] A finding stores its title in one language, English or
#              Portuguese, and the title is part of the finding fingerprint, so the
#              stored text never changes. Every title of the detections, of the
#              collectors and of the correlation shows in the language of the screen.
#
# AUTHOR: Mario Luz
# ==============================================================================
"""Titles of the findings in the screen language."""

import ast
import glob
import io
import os
import sys

import pytest

from src.core import i18n
from src.core.findings import Finding, SEV_HIGH, SRC_HEURISTIC

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PT, EN = "pt-BR", "en"


def _cadeia(no):
    """Text of a string literal node, or None (Python 3.6 parses it as ast.Str)."""
    if sys.version_info < (3, 8):
        return no.s if isinstance(no, ast.Str) else None
    return no.value if isinstance(no, ast.Constant) and isinstance(no.value, str) else None


def _textos(no):
    """Constant strings of the expression (template side of %, both sides of an if)."""
    if _cadeia(no) is not None:
        return [_cadeia(no)]
    if isinstance(no, ast.BinOp) and isinstance(no.op, ast.Mod):
        return _textos(no.left)
    if isinstance(no, ast.IfExp):
        return _textos(no.body) + _textos(no.orelse)
    return []


def _titulos():
    """(file, title template) of every Finding of src/ and of every title built in a variable."""
    saida = []
    for pasta in ("collectors", "core", "detections"):
        for arq in sorted(glob.glob(os.path.join(RAIZ, "src", pasta, "*.py"))):
            arvore = ast.parse(io.open(arq, encoding="utf-8").read())
            for no in ast.walk(arvore):
                alvo = None
                if isinstance(no, ast.Call) and getattr(no.func, "id", getattr(no.func, "attr", "")) == "Finding":
                    alvo = ([k.value for k in no.keywords if k.arg == "title"] or no.args[:1] or [None])[0]
                elif (pasta != "core" and isinstance(no, ast.Assign) and len(no.targets) == 1
                      and getattr(no.targets[0], "id", "") in ("title", "titulo")):
                    alvo = no.value
                if alvo is not None:
                    saida.extend((os.path.basename(arq), t) for t in _textos(alvo))
    return saida


TITULOS = _titulos()


def _amostra(molde):
    """Template filled with sample values."""
    return molde.replace("%s", "valor1").replace("%d", "7")


def test_os_titulos_foram_encontrados():
    """The walk finds the titles of the modules, including those built in a variable."""
    textos = [t for _a, t in TITULOS]
    assert len(textos) >= 60
    assert "Local accounts inventoried" in textos and "Chaves autorizadas do SSH presentes" in textos
    assert "Privileged container (full host privilege)" in textos
    assert "Root process of a user session whose original parent is gone" in textos


@pytest.mark.parametrize("arquivo,texto", TITULOS)
def test_todo_titulo_tem_os_dois_idiomas(arquivo, texto):
    """Every title is in the catalogue of the language it is not stored in."""
    assert texto in i18n.FRASES_EM_INGLES or texto in i18n.INGLES, (arquivo, texto)


@pytest.mark.parametrize("arquivo,texto", TITULOS)
def test_titulo_no_cartao_nos_dois_idiomas(arquivo, texto):
    """The title changes on the screen of the other language."""
    titulo = _amostra(texto)
    html = "<span class=\"fnd-title\">%s</span>" % titulo
    pt, en = i18n.traduzir_html(html, PT), i18n.traduzir_html(html, EN)
    if texto in i18n.FRASES_EM_INGLES:
        assert titulo not in pt, (arquivo, pt)
        assert en == html
    else:
        assert titulo not in en, (arquivo, en)
    for pagina in (pt, en):
        assert "valor1" in pagina or "%s" not in texto


def test_impressao_digital_nao_muda():
    """The stored title stays in English, so the fingerprint of an old finding is the same."""
    titulo = "Program running from a temporary folder: /dev/shm/x"
    antes = Finding(title=titulo, severity=SEV_HIGH, source=SRC_HEURISTIC, category="process",
                    target="pid 1").fingerprint
    pt = i18n.traduzir_html("<span class=\"fnd-title\">%s</span>" % titulo, PT)
    assert "Programa executando de uma pasta tempor\u00e1ria: /dev/shm/x" in pt
    assert Finding(title=titulo, severity=SEV_HIGH, source=SRC_HEURISTIC, category="process",
                   target="pid 1").fingerprint == antes

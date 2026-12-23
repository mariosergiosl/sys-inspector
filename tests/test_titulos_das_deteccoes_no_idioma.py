# ==============================================================================
# FILE: tests/test_titulos_das_deteccoes_no_idioma.py
# DESCRIPTION: [F-509] The detection modules store the finding title in English, and
#              the title is part of the finding fingerprint, so the stored text never
#              changes. On the Portuguese screen every title shows in Portuguese, on
#              the English one as it is, and the fingerprint stays the same.
#
# AUTHOR: Mario Luz
# ==============================================================================
"""Titles of the detection modules in the screen language."""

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
    """(module, title template) of every title= and every assignment to titulo in src/detections."""
    saida = []
    for arq in sorted(glob.glob(os.path.join(RAIZ, "src", "detections", "*.py"))):
        arvore = ast.parse(io.open(arq, encoding="utf-8").read())
        for no in ast.walk(arvore):
            alvo = None
            if isinstance(no, ast.keyword) and no.arg == "title":
                alvo = no.value
            elif isinstance(no, ast.Assign) and len(no.targets) == 1 and getattr(no.targets[0], "id", "") == "titulo":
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
    assert len(textos) >= 19
    assert "Privileged container (full host privilege)" in textos
    assert "Root process of a user session whose original parent is gone" in textos


@pytest.mark.parametrize("arquivo,texto", TITULOS)
def test_todo_titulo_tem_portugues(arquivo, texto):
    """Every title the modules store has a Portuguese version for the screen."""
    assert texto in i18n.FRASES_EM_INGLES or texto in i18n.INGLES, (arquivo, texto)


@pytest.mark.parametrize("arquivo,texto", TITULOS)
def test_titulo_no_cartao_nos_dois_idiomas(arquivo, texto):
    """The card title changes on the Portuguese screen and stays as it is on the English one."""
    titulo = _amostra(texto)
    html = "<span class=\"fnd-title\">%s</span>" % titulo
    pt = i18n.traduzir_html(html, PT)
    assert titulo not in pt, (arquivo, pt)
    assert "valor1" in pt or "%s" not in texto
    assert i18n.traduzir_html(html, EN) == html


def test_impressao_digital_nao_muda():
    """The stored title stays in English, so the fingerprint of an old finding is the same."""
    titulo = "Program running from a temporary folder: /dev/shm/x"
    antes = Finding(title=titulo, severity=SEV_HIGH, source=SRC_HEURISTIC, category="process",
                    target="pid 1").fingerprint
    pt = i18n.traduzir_html("<span class=\"fnd-title\">%s</span>" % titulo, PT)
    assert "Programa executando de uma pasta tempor\u00e1ria: /dev/shm/x" in pt
    assert Finding(title=titulo, severity=SEV_HIGH, source=SRC_HEURISTIC, category="process",
                   target="pid 1").fingerprint == antes

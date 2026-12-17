# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_suite_sem_api_ausente_no_python_do_lab.py
# DESCRIPTION: Code and tests do not use an argument the lab Python does not have.
#
# WHY: On 2026-11-10 the suite failed on VM .161 (Python 3.6.15) with "write_text() got an unexpected keyword argument
# 'newline'": the test of the scenario that littered /tmp used Path.write_text(newline=), which only exists in Python
# 3.10+. On Windows (3.14) and in CI (3.10) it passed, so neither would report it. This test reads the source and fails
# on
# the use, without depending on the Python running the suite.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Path.write_text(newline=) arrived in 3.10; Path.read_text(newline=) in 3.13. ".*" and not "[^)]*": the argument may
# have
# a call with parentheses before newline= (write_text(_script_do_pivot(), newline=...) escaped that way).
PADRAO = re.compile(r"\.(write_text|read_text)\(.*\bnewline\s*=")


def _arquivos_python():
    """Every .py of src/, tests/ and tools/."""
    for pasta in ("src", "tests", "tools"):
        for raiz, _dirs, nomes in os.walk(os.path.join(RAIZ, pasta)):
            for nome in nomes:
                if nome.endswith(".py"):
                    yield os.path.join(raiz, nome)


def _ocorrencias(texto):
    """Lines (1-based) with write_text/read_text receiving newline=."""
    return [n for n, linha in enumerate(texto.splitlines(), 1) if PADRAO.search(linha)]


def test_nenhum_write_text_ou_read_text_com_newline():
    """Fails on the 2026-11-10 defect in any file of the project."""
    achados = []
    for caminho in _arquivos_python():
        if os.path.abspath(caminho) == os.path.abspath(__file__):
            continue
        with io.open(caminho, encoding="utf-8") as fh:
            for n in _ocorrencias(fh.read()):
                achados.append("%s:%d" % (os.path.relpath(caminho, RAIZ), n))
    assert achados == [], "argumento ausente no Python 3.6: %s" % achados


def test_o_padrao_reconhece_a_linha_do_defeito():
    """The detector reports the exact line that failed on .161 and does not report the fix."""
    assert _ocorrencias('        caminho.write_text(texto, newline="\\n")\n') == [1]
    assert _ocorrencias('    script.write_text(_script_do_pivot(), newline="\\n")\n') == [1]
    assert _ocorrencias('p.read_text(encoding="utf-8", newline="")\n') == [1]
    assert _ocorrencias('with io.open(p, "w", newline="\\n") as fh:\n') == []
    assert _ocorrencias('p.write_text(texto)\n') == []

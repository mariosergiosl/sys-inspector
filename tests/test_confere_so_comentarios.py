# -*- coding: us-ascii -*-
# SPDX-License-Identifier: AGPL-3.0-only
"""
tools/confere_so_comentarios.py: accepts comment and docstring rewrites and
rejects any change to code, strings or keys (copies with a deliberate defect).
"""

import importlib.util
import os

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "confere_so_comentarios", os.path.join(RAIZ, "tools", "confere_so_comentarios.py"))
conf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(conf)

PY = '''"""Modulo de teste."""
import os

# comentario em portugues
def f(x):
    """Faz algo."""
    return os.path.join(x, "nao traduzir")  # fim
'''


def test_python_so_comentarios_e_docstrings_aceito():
    novo = PY.replace("Modulo de teste.", "Test module.\n\nMore text.").replace(
        "comentario em portugues", "comment in English\n# second line").replace(
        "Faz algo.", "Does something.").replace("# fim", "# end")
    assert conf.comparar(PY, novo, "a.py") == []


def test_python_string_alterada_reprova():
    assert conf.comparar(PY, PY.replace('"nao traduzir"', '"do not translate"'), "a.py")


def test_python_identificador_alterado_reprova():
    assert conf.comparar(PY, PY.replace("def f(x)", "def g(x)"), "a.py")


def test_python_string_que_nao_e_docstring_reprova():
    antigo = 'X = 1\n"texto solto"\n'
    # A loose string that does not open a module, class or function is not a docstring.
    assert conf.comparar(antigo, antigo.replace("texto solto", "loose text"), "a.py")
    antigo = 'X = "valor"\n'
    assert conf.comparar(antigo, 'X = "value"\n', "a.py")


SH = '''#!/bin/bash
# comentario
echo "nao traduzir"  # fim
    # recuado
x=1
'''


def test_shell_comentario_inteiro_aceito():
    novo = SH.replace("# comentario", "# comment\n# more").replace("# recuado", "# indented")
    assert conf.comparar(SH, novo, "a.sh") == []


def test_shell_comentario_no_fim_da_linha_e_codigo_reprovam():
    assert conf.comparar(SH, SH.replace('"nao traduzir"', '"x"'), "a.sh")
    assert conf.comparar(SH, SH.replace("x=1", "x=2"), "a.sh")
    # The comment at the end of the line is part of the code line: it only changes with separate proof.
    assert conf.comparar(SH, SH.replace("# fim", "# end"), "a.sh")


def test_c_usa_os_marcadores_de_comentario_do_c():
    antigo = "/* um\n * dois\n */\nint x; // fim\n"
    novo = "/* one\n * two\n */\nint x; // fim\n"
    assert conf.comparar(antigo, novo, "a.c") == []
    assert conf.comparar(antigo, antigo.replace("int x", "int y"), "a.c")

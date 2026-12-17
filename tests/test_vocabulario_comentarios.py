# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_vocabulario_comentarios.py
# DESCRIPTION: Round I (hygiene): comments and docstrings of src/ and tools/ without "frota", without "em campo"/"de
#              campo"
# as an environment and without "producao" as a segment. Identifiers (the frota variable, the get_fleet_status method)
# are
# left out: only comment text.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re
import tokenize

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# "no campo" is left out: it is the field of a structure ("no campo valor"); an old name quoted also is ("Frota e
# distribuido" was a theme).
PROIBIDO = re.compile(r"(?<!\")\bfrota\b|\b(?:em|de) campo\b|\bproducao\b", re.I)


def _textos(caminho):
    """Comments and docstrings (string alone on the line) of the file."""
    fonte = io.open(caminho, encoding="utf-8").read()
    toks = list(tokenize.generate_tokens(io.StringIO(fonte).readline))
    for i, t in enumerate(toks):
        if t.type == tokenize.COMMENT:
            yield t.start[0], t.string
        elif t.type == tokenize.STRING and t.string.lstrip("rbuRBU").startswith(('"""', "'''")):
            seguinte = toks[i + 1] if i + 1 < len(toks) else None
            if seguinte is not None and seguinte.type in (tokenize.NEWLINE, tokenize.NL):
                yield t.start[0], t.string


def _achados(pastas):
    ruins = []
    for pasta in pastas:
        for base, _dirs, arquivos in os.walk(os.path.join(RAIZ, pasta)):
            for nome in arquivos:
                if nome.endswith(".py"):
                    p = os.path.join(base, nome)
                    for linha, texto in _textos(p):
                        if PROIBIDO.search(texto):
                            ruins.append("%s:%d" % (os.path.relpath(p, RAIZ), linha))
    return ruins


def test_comentarios_sem_vocabulario_proibido():
    assert _achados(("src", "tools")) == []


def test_detector_acusa_comentario_e_ignora_identificador(tmp_path):
    (tmp_path / "x.py").write_text("frota = 1\n# medido em campo\ndef f():\n    \"\"\"Da frota.\"\"\"\n")
    global RAIZ
    antes = RAIZ
    RAIZ = str(tmp_path.parent)
    try:
        assert _achados((tmp_path.name,)) == [os.path.join(tmp_path.name, "x.py") + ":2",
                                              os.path.join(tmp_path.name, "x.py") + ":4"]
    finally:
        RAIZ = antes

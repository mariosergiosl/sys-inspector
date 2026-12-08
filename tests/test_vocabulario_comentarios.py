# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_vocabulario_comentarios.py
# DESCRIPTION: Rodada I (higiene): comentarios e docstrings de src/ e tools/
#              sem "frota", sem "em campo"/"de campo" como ambiente e sem
#              "producao" como segmento. Identificadores (a variavel frota, o
#              metodo get_fleet_status) ficam de fora: so texto de comentario.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re
import tokenize

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# "no campo" fica de fora: e o campo de uma estrutura ("no campo valor"); nome
# antigo citado entre aspas tambem ("Frota e distribuido" era um tema).
PROIBIDO = re.compile(r"(?<!\")\bfrota\b|\b(?:em|de) campo\b|\bproducao\b", re.I)


def _textos(caminho):
    """Comentarios e docstrings (string sozinha na linha) do arquivo."""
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

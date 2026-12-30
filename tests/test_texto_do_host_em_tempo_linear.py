# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_texto_do_host_em_tempo_linear.py
# DESCRIPTION: [F-564] Text written by any user of a host (command line, unit file,
#              log line, finding text) goes through the server and the agent in linear
#              time. Until 2.0.3 a process with 2,000 spaces in its command line held
#              the server for 12 seconds. Each case runs in its own process, so a
#              version with the defect is refused by the time limit instead of
#              holding the suite.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import itertools
import os
import re
import subprocess
import sys

import pytest

from src.collectors import persistence as P
from src.core import i18n
from src.core.textos_do_agente import MOLDE_ARQUIVO_DE_CREDENCIAL, partes_do_achado

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIMITE_S = 25
N = 100000

PAGINA = """
from src.core.i18n import traduzir_html
for idioma in ("en", "pt"):
    pagina = "<html><body><td>" + INICIO + REPETIDO * N + "x!</td></body></html>"
    assert "x!</td>" in traduzir_html(pagina, idioma)
"""
PROCESSO = """
import sys, types
if sys.platform == "win32":
    sys.modules.setdefault("pwd", types.ModuleType("pwd"))
from src.collectors.process_tree import ProcessNode
from src.exporters import html_report as h
class Arvore(object):
    nodes = {1: ProcessNode(1, 0, "/sbin/init", 0, 120, None),
             50: ProcessNode(50, 1, "/bin/sleep 9" + " " * N + "x", 1000, 120, None)}
Arvore.nodes[1].children = [Arvore.nodes[50]]
import html
assert "/bin/sleep" in html.unescape(str(h.detalhe_de_um_processo({}, Arvore(), 50)))
"""
EVENTOS = """
from src.core.i18n import traduzir_html
from src.exporters import html_report as h
bloco = {"modo": "hibrido", "desde": 1.0, "ate": 9.0, "descartados": 0, "registros": [
    {"ts": 2.0, "tipo": "exec", "descricao": "x", "pid": 50, "comm": "sleep", "arquivo": "/bin/sleep",
     "args": "9" + " " * N + "x"}]}
import html
assert "/bin/sleep" in html.unescape(traduzir_html(h.render_eventos_entre_capturas(bloco), "en"))
"""
AGENTE = {
    "unit with blank lines": "from src.collectors import persistence as P; "
                             "P.unit_executa_de_caminho_inseguro('[Service]' + chr(10) * N + 'x')",
    "program name of dots": "from src.collectors import persistence as P; P._nome('.' * N + 'x')",
    "option full of c": "from src.collectors import persistence as P; "
                        "P.unit_executa_de_caminho_inseguro('ExecStart=/bin/sh -' + 'c' * N + '1 x')",
    "audit word without =": "from src.collectors import logs_do_host as L; assert L._campos('a' * N) == {}",
    "finding of an old capture": "from src.core.textos_do_agente import partes_do_achado; "
                                 "partes_do_achado({'title': 'x', 'description': ' opened ' * N})",
}


def _roda(codigo):
    """Runs the code in another process; a TimeoutExpired is the refusal."""
    subprocess.run([sys.executable, "-c", "N = %d\n%s" % (N, codigo)], cwd=RAIZ, check=True, timeout=LIMITE_S,
                   env=dict(os.environ, PYTHONPATH=RAIZ, PYTHONIOENCODING="utf-8"))


@pytest.mark.parametrize("inicio", [":a", "/usr/bin/x a"])
@pytest.mark.parametrize("repetido", [" ", "\t", "\n", "\u00a0"], ids=["space", "tab", "line break", "nbsp"])
def test_pagina_com_cem_mil_caracteres_de_espaco(inicio, repetido):
    """FAILS on 2.0.3: cubic time."""
    _roda("INICIO, REPETIDO = %a, %a\n%s" % (inicio, repetido, PAGINA))


@pytest.mark.parametrize("codigo", [PROCESSO, EVENTOS], ids=["process detail", "events between captures"])
def test_telas_com_linha_de_comando_longa(codigo):
    """FAILS on 2.0.3: cubic time."""
    _roda(codigo)


@pytest.mark.parametrize("caso", sorted(AGENTE))
def test_expressoes_do_agente(caso):
    _roda(AGENTE[caso])


# ------------------------------------------------------------------------------
# THE RESULT IS THE SAME
# ------------------------------------------------------------------------------
ANTIGA = re.compile("^([^\\w\\s(\\[\"']*\\s*)(\\w.*?)(\\s*[:;\u00b7(]?\\s*)$", re.U | re.S)


def _pela_antiga(texto):
    achado = ANTIGA.match(texto)
    return achado and achado.groups()


def test_moldura_igual_nos_rotulos_do_catalogo():
    molduras = (("", ""), ("\u2022 ", ""), (": ", " "), ("", ":"), ("- ", " (\n"), ("\u2022\u00a0", " \u00b7 "))
    for chave in itertools.chain(i18n.INGLES, i18n.PORTUGUES, i18n.INGLES.values(), i18n.PORTUGUES.values()):
        for antes, depois in molduras:
            texto = antes + chave + depois
            assert i18n._separa_moldura(texto) == _pela_antiga(texto), repr(texto)


def test_moldura_igual_em_todo_texto_curto():
    for tamanho in range(6):
        for letras in itertools.product("a_ \n\u00a0:\u00b7(-'", repeat=tamanho):
            texto = "".join(letras)
            assert i18n._separa_moldura(texto) == _pela_antiga(texto), repr(texto)


def test_achado_antigo_continua_reconhecido():
    ingles = [i18n.t(m, i18n.EN) for m in MOLDE_ARQUIVO_DE_CREDENCIAL]
    partes = partes_do_achado({"title": ingles[0] % "7", "description": ingles[1] % ("a b", "/etc/shadow")})
    assert partes["title"][1] == ["7"] and partes["description"][1] == ["a b", "/etc/shadow"]
    assert partes_do_achado({"title": ingles[0] % "7", "description": "x"}) is None


@pytest.mark.parametrize("unit, esperado", [
    ("[Service]\nExecStart=\nExecStart=/tmp/x\n", "/tmp/x"),            # FAILS on 2.0.3
    ("[Service]\n\n\n  ExecStart = /tmp/x\n", "/tmp/x"),
    ("[Service]\nExecStart=/bin/sh -ec /tmp/x\n", "/tmp/x"),
    ("[Service]\nExecStart=\nUser=/tmp/x\n", None)])
def test_exec_vazio_nao_esconde_o_comando_da_linha_seguinte(unit, esperado):
    """[F-566] "ExecStart=" clears the list in systemd; it swallowed the next line, which was not checked."""
    assert P.unit_executa_de_caminho_inseguro(unit) == esperado

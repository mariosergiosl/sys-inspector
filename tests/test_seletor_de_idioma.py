# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_seletor_de_idioma.py
# DESCRIPTION: UX-043: os botoes PT | EN nao trocavam o idioma. Dentro de um
#              onclick inline o nome URL resolve como document.URL (texto), e
#              "new URL(location.href)" levantava TypeError antes do reload.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import re

from src.core.i18n import seletor_de_idioma

_RAIZ = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")


def test_seletor_usa_o_construtor_da_janela():
    html = seletor_de_idioma()
    assert html.count("new window.URL(location.href)") == 2
    assert not re.search(r"new URL\(", html)


def test_new_url_so_fora_de_onclick_inline():
    """
    "new URL(" so pode aparecer em funcao de bloco <script>, onde URL e o
    construtor. Excecao conferida: eAcao, em server_controller.py, e funcao de
    script, nao onclick.
    """
    permitidos = {"server_controller.py": 1}
    achados = {}
    for pasta, _dirs, arquivos in os.walk(_RAIZ):
        for nome in arquivos:
            if nome.endswith(".py"):
                texto = open(os.path.join(pasta, nome), encoding="utf-8").read()
                n = len(re.findall(r"new URL\(", texto))
                if n:
                    achados[nome] = n
    assert achados == permitidos, achados

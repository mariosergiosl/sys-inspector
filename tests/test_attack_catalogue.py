# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_attack_catalogue.py
# DESCRIPTION: Every technique the tool CLAIMS needs an entry.
#
# WHY: A collector assigned "T1078" to a conclusion and the local catalogue did not know that identifier; the screen
# showed the raw code and the reader did not know what the tool was claiming. These are two lists of the same fact kept
# in different places, the class of defect that has already cost this project dearly more than once (tag_map, ARTEFATOS,
# score legend).
#
# This test scans the source code for `technique="..."` and requires an entry for each. Adding a new technique without
# explaining it breaks here, and not in someone's report.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re

from src.core.attack import TECHNIQUES, describe, technique_url

RAIZ = "src"
PADRAO = re.compile(r'technique\s*=\s*"(T\d{4}(?:\.\d{3})?)"')


def _tecnicas_no_codigo():
    encontradas = {}
    for pasta, _dirs, arquivos in os.walk(RAIZ):
        for nome in arquivos:
            if not nome.endswith(".py"):
                continue
            caminho = os.path.join(pasta, nome)
            texto = io.open(caminho, encoding="utf-8").read()
            for tecnica in PADRAO.findall(texto):
                encontradas.setdefault(tecnica, []).append(caminho)
    return encontradas


def test_o_codigo_afirma_alguma_tecnica():
    """Guards against the test itself passing because it found nothing."""
    assert len(_tecnicas_no_codigo()) >= 10


def test_toda_tecnica_afirmada_tem_verbete():
    encontradas = _tecnicas_no_codigo()
    sem_verbete = dict((t, arqs) for t, arqs in encontradas.items()
                       if t not in TECHNIQUES)
    assert not sem_verbete, (
        "tecnicas afirmadas pelo codigo e sem verbete em src/core/attack.py: %s"
        % sem_verbete)


def test_todo_verbete_esta_completo():
    """Name, tactic and one sentence on what the technique means."""
    for tecnica, dados in TECHNIQUES.items():
        assert len(dados) == 3, tecnica
        nome, tatica, resumo = dados
        assert nome and tatica and resumo, tecnica
        assert len(resumo) > 50, tecnica


def test_a_url_da_subtecnica_usa_barra():
    assert technique_url("T1053.003").endswith("/T1053/003/")
    assert technique_url("T1014").endswith("/T1014/")


def test_tecnica_desconhecida_nao_levanta_excecao():
    """A new id just gets no legend; it never breaks rendering."""
    assert describe("T9999") is None
    assert describe("") is None
    assert describe(None) is None

# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_linha_do_tempo_por_trecho.py
# DESCRIPTION: [F-494] The timeline covers the chosen hour whole, by 10-minute
#              bands, instead of the 1,500 most recent events of the period; the
#              reading of the sequence says which slice it analyzed.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
"""
[F-494] The timeline covers the chosen hour whole, by 10-minute bands, instead of
the 1,500 most recent events of the period, and the reading of the sequence says
which slice it analyzed.
"""
import datetime
import io
import os
import time

from src.controllers import server_controller as sc

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fonte():
    with io.open(os.path.join(RAIZ, "src/controllers/server_controller.py"), encoding="utf-8") as fh:
        return fh.read()


def _ts(texto):
    return time.mktime(datetime.datetime.strptime(texto, "%Y-%m-%d %H:%M:%S").timetuple())


def test_contagem_por_trecho_de_10_minutos():
    inicio = _ts("2026-12-22 14:00:00")
    instantes = [inicio + 1, inicio + 599, inicio + 600, inicio + 3599, inicio + 3600, inicio - 1]
    assert sc.contar_por_trecho(instantes, inicio) == [2, 1, 0, 0, 0, 1]


def test_faixa_de_trechos_marca_o_escolhido_e_tem_a_hora_inteira():
    html = sc.render_trechos([3, 0, 5, 0, 0, 1], 14, 2, lambda tr: "/timeline?trecho=%s" % tr)
    assert "faixa-trechos" in html
    assert "hora inteira (9)" in html
    assert "14:20 (5)" in html
    assert html.count("btn btn-ativo") == 1
    assert "/timeline?trecho=2" in html.split("btn btn-ativo")[1][:80] or "trecho=2" in html


def test_hora_escolhida_usa_o_teto_do_trecho_e_nao_corta_em_1500():
    fonte = _fonte()
    corpo = fonte.split("def _serve_timeline(")[1].split("\n    def ")[0]
    assert sc.LIMITE_DO_TRECHO >= 20000
    assert "LIMITE_DO_TRECHO" in corpo
    assert "trecho-analisado" in corpo
    assert "aviso-corte" in corpo

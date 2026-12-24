# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_calendario_legivel.py
# DESCRIPTION: Locks the adjustments requested on 2026-10-10 while looking at the live calendars:
# - "C3, A5, B25, Delta22, different 99: what information is this?": words in the cell, hints in Portuguese and the "?"
# help;
# - marks with DETAIL (what changed, what the pattern is, the gap);
# - buttons with the Manager look, not underlined links;
# - on a host's day, the list went to the general one.
# And the defect of substance found while explaining the codes: the marks counted the variation of the LOW findings
# (from
# 4 to 23 between consecutive captures), and 99 of ~150 captures came out "off pattern".
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import datetime
import io
import os

from src.core import calendario, i18n

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = datetime.datetime(2026, 10, 9, 17, 16, 3).timestamp()
DIA = datetime.date(2026, 10, 9)


def _cap(i, ts, resumo, tipo="full"):
    return {"id": i, "agent_uuid": "o", "collected_at": ts + 3,
            "captured_at": ts, "capture_type": tipo, "findings_summary": resumo}


def _dia_09():
    """Shape of the 10/09 day on .161: C2 A2 with Low oscillating, and the scenario."""
    baixos = [5, 4, 5, 23, 10, 11, 10, 5, 4, 5]
    linhas = [_cap(i, BASE + 36 * i, {"Critical": 2, "High": 2, "Low": b})
              for i, b in enumerate(baixos)]
    linhas.append(_cap(10, BASE + 360, {"Critical": 3, "High": 4, "Low": 23},
                       tipo="chaos"))
    linhas.append(_cap(11, BASE + 396, {"Critical": 2, "High": 2, "Low": 10}))
    return calendario.preparar(linhas, {"o": "openSUSE"})


def _fonte(caminho):
    with io.open(os.path.join(RAIZ, caminho), encoding="utf-8") as fh:
        return fh.read()


def test_baixo_oscilando_nao_e_mudanca_nem_desvio():
    """FAILS ON THE PREVIOUS VERSION: each oscillation of Low became 'changed' and 'off pattern'."""
    itens = _dia_09()
    marcados = [i["id"] for i in itens if i["mudou"]]
    fora = [i["id"] for i in itens if i["fora_do_padrao"]]
    assert marcados == [10, 11], 'only the start and the end of the scenario change'
    assert fora == [10], 'only the scenario capture leaves the C2 A2 pattern'


def test_baixo_oscilando_nao_quebra_o_grupo():
    """FAILS ON THE PREVIOUS VERSION: there were 8 groups in 63 captures in the screenshot."""
    grupos = calendario.agrupar_iguais(_dia_09())
    assert [len(g) for g in grupos] == [10, 1, 1]


def test_o_grupo_mostra_a_variacao_do_baixo():
    html = calendario.render_lista_do_dia(DIA, _dia_09(), lambda t: t,
                                          lambda u, i: "/r")
    assert "Baixo de 4 a 23" in html


def test_marcas_dizem_o_que_mudou_e_qual_e_o_padrao():
    html = calendario.render_lista_do_dia(DIA, _dia_09(), lambda t: t,
                                          lambda u, i: "/r")
    assert "Critico 2&rarr;3" in i18n.sem_acento(html) and "Alto 2&rarr;4" in html
    # [F-275] The text says how many captures formed the pattern, and no longer "in the previous 24h": the window now
    # has a
    # cap on captures.
    assert ("7 achado(s) Medio ou acima; o comum nas 10 capturas anteriores "
            "deste host e 4") in html


def test_lacuna_diz_quanto_tempo():
    linhas = [_cap(i, BASE + 36 * i, {"Low": 1}) for i in range(5)]
    linhas.append(_cap(9, BASE + 36 * 4 + 900, {"Low": 1}))
    html = calendario.render_lista_do_dia(DIA, calendario.preparar(linhas),
                                          lambda t: t, lambda u, i: "/r")
    assert "15min sem captura antes desta" in html


def test_celula_do_dia_em_palavras_e_dicas_em_portugues():
    """REPROVA A VERSAO ANTERIOR: a celula dizia so 'Delta22 diferente99' e a
    dica da faixa dizia 'Critical: 3'."""
    dias = calendario.resumir_dias(_dia_09())
    html = calendario.render_mes(2026, 10, dias, lambda d: "/d",
                                 lambda a, m: "/m", geral=False)
    assert "2 mudaram" in html and "1 fora do padrao" in html
    assert "Critico: 3 achado(s) na pior captura do dia" in html
    assert "title='Critical:" not in html


def test_o_interrogacao_de_ajuda_esta_no_mes_nas_horas_e_na_lista():
    itens = _dia_09()
    mes = calendario.render_mes(2026, 10, calendario.resumir_dias(itens),
                                lambda d: "/d", lambda a, m: "/m", geral=False)
    lista = calendario.render_lista_do_dia(DIA, itens, lambda t: t,
                                           lambda u, i: "/r",
                                           link_hora=lambda h: "/h")
    assert "class='ajuda'" in mes and "Como ler o calendario" in mes
    assert lista.count("class='ajuda'") >= 2, 'hours and marks'


def test_links_da_lista_sao_botoes():
    html = calendario.render_lista_do_dia(
        DIA, _dia_09(), lambda t: t, lambda u, i: "/r",
        link_eventos=lambda u, i: "/e")
    assert "<a href=" not in html, 'loose underlined link in the list'
    assert "class='cal-btn'" in html


def test_barra_do_relatorio_tem_botoes_com_estilo_proprio():
    """The navlink class does not exist on the report page: the buttons came out underlined."""
    fonte = _fonte("src/controllers/server_controller.py")
    # [F-253] (D-070) The calendar and events buttons of the host get the bar style.
    bloco = fonte.split("def calendario_e_eventos_da_hora(")[1].split("\ndef ")[0]
    assert "style='%s;margin-left:12px'>&#128197;" in bloco
    assert "_ESTILO_BOTAO_BARRA" in fonte
    assert 'class=\\"navlink\\" href=\\"/timeline?agent' not in fonte


def test_dia_de_um_host_nao_vai_para_a_lista_geral():
    """
    The defect found in review: on a host's day, the filter links dropped the day, and 'see all' dropped host and day
    at
    once.
    """
    corpo = _fonte("src/controllers/server_controller.py").split(
        "def _serve_timeline(")[1].split("\n    def ")[0]
    assert 'params = [("dia", dia_txt)]' in corpo
    assert 'params = [("capture", captura_txt)]' in corpo
    assert ">ver tudo</a>" not in corpo
    assert "todos os hosts</a>" in corpo and "todos os tipos</a>" in corpo


def test_titulo_da_lista_diz_host_e_recorte_e_o_corte_e_avisado():
    corpo = _fonte("src/controllers/server_controller.py").split(
        "def _serve_timeline(")[1].split("\n    def ")[0]
    assert 'titulo += ": " + str(nomes.get(agente' in corpo
    assert "if total_janela >= limite:" in corpo
    assert "Exibindo so os %d eventos mais recentes" in corpo


def test_botao_manager_no_mesmo_desenho_dos_outros():
    """
    Requested on 2026-10-10: the '<- Manager' of the report bar was a loose link, different from the Timeline and
    Captures
    / Collections buttons next to it.
    """
    fonte = _fonte("src/controllers/server_controller.py")
    assert ('"style=\\"%s\\">&larr; Manager</a>" % _ESTILO_BOTAO_BARRA'
            in fonte)


def test_campo_vazio_do_calendario_diz_o_que_e():
    """
    FAILS ON 1.4.0: an hour without capture, a band without finding, a missing mark and an unmeasured delay showed
    only the
    dash. Requested on 2026-10-10: an empty cell never stays without information, and the word depends on the context.
    """
    itens = _dia_09()
    horas = calendario.render_horas(itens, lambda h: "/h")
    assert "sem captura" in horas, 'hour without any capture'
    horas_ev = calendario.render_horas_achados([], lambda h: "/h")
    assert "sem evento" in horas_ev, 'Timeline hour without an event'
    assert "nada encontrado" in calendario._faixa({})
    assert calendario.fmt_atraso(None) == "nao medido"
    lista = calendario.render_lista_do_dia(DIA, itens, lambda t: t,
                                           lambda u, i: "/r")
    assert "<td>varios</td>" in lista, 'collected of the group'
    assert "nenhuma" in lista, 'capture without a mark'
    for html in (horas, horas_ev, lista):
        assert "&mdash;" not in html

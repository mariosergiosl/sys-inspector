# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_arraste_de_coluna.py
# DESCRIPTION: Locks the fix of the "jump" when dragging a column border (F-250), in the report and in the Manager,
#              which
# use the same core.
#
# WHY: Noted on 2026-10-09 while evaluating 1.3.1: clicking the border between "Command Tree" and "PID" made the columns
# jump, the cursor ended up outside the handle and the drag went on "in the wrong place". Measured in Chrome: variables
# adding up to 1670px in a 1887px box, the column declared 540px and drawn 610px; 1px of drag took it to 662px, with the
# handle 51px right of the cursor, and 100px of drag yielded only 66px.
#
# Cause: the table fills the box width (F-230) and the browser spreads the leftover among the columns. The drag started
# from the DRAWN width and stored it in the variable, causing a new distribution. Freezing the widths already existed,
# but only in the Manager branch without a variable, which was the path of neither screen.
#
# There is no browser in CI, so these tests look at the generated JS core. The behavior proof was the measurement in the
# browser, recorded in the backlog.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re

from src.exporters.web_assets import _JS_COLUNAS_CORE


def _corpo_do_mousedown():
    """Returns the mousedown handler of the drag core."""
    m = re.search(r"addEventListener\('mousedown', function\(e\)\{(.*?)\n    \}\);",
                  _JS_COLUNAS_CORE, re.S)
    assert m, 'the drag core lost the mousedown handler'
    return m.group(1)


def _corpo_do_mousemove():
    """Returns the mousemove handler of the drag core."""
    # Since 2026-11-23 (UX-010) the handler is the named function `mover`, bound to the document only during the drag.
    m = re.search(r"function mover\(e\)\{(.*?)\n    \}\n",
                  _JS_COLUNAS_CORE, re.S)
    assert m, 'the drag core lost the mousemove handler'
    return m.group(1)


def test_mousedown_congela_todas_as_colunas_sem_condicao():
    """
    Freezing applies to both screens, not only to a table without a variable.

    In the defective version it was inside `if (!variavel)`, and both screens have a variable: freezing never ran.
    """
    corpo = _corpo_do_mousedown()
    assert "linha.children" in corpo and "offsetWidth" in corpo, (
        'the click no longer freezes the drawn width of the columns')
    assert "if (!variavel)" not in corpo, (
        "o congelamento voltou a depender da ausencia de variavel, e as duas "
        "telas tem variavel: a coluna volta a pular no primeiro pixel")


def test_congelamento_mede_todas_antes_de_gravar_qualquer_uma():
    """
    Storing one column redistributes the table at once: reading the next one after that returns an already changed
    width.

    Defect of the FIRST version of this fix, measured in Chrome on 2026-10-09: the loop did `gravar(c, c.offsetWidth)`
    column by column; PID drawn at 102px was stored as 83px and the dragged column jumped from 917px to 1097px on the
    click
    itself. Every `offsetWidth` of the click must come before the first `gravar(`.
    """
    corpo = _corpo_do_mousedown()
    assert "gravar(" in corpo, 'the click no longer stores the widths'
    ultima_leitura = corpo.rfind("offsetWidth")
    primeira_gravacao = corpo.find("gravar(")
    assert ultima_leitura < primeira_gravacao, (
        "o clique voltou a ler largura depois de ja ter gravado outra: cada "
        "leitura sai redistribuida e a coluna pula no clique")


def test_congelamento_grava_na_variavel_do_colgroup():
    """
    Freezing by writing to the <th> does not help: with table-layout:fixed the colgroup rules. The width must go to
    the
    variable it reads.
    """
    assert "colgroup col" in _JS_COLUNAS_CORE, (
        'the drag no longer finds the variable through the colgroup')
    assert "setProperty(v, largura" in _JS_COLUNAS_CORE, (
        'the drag no longer stores into the column variable')


def test_ultima_coluna_absorve_o_encolhimento():
    """
    When a column shrinks, the last one grows by the same amount and the table keeps filling the box (F-230) without
    redistributing: the column follows the cursor.
    """
    corpo = _corpo_do_mousemove()
    assert "gravar(ultima" in corpo, (
        "a ultima coluna deixou de absorver a diferenca ao encolher")
    assert "Math.max(0, iniW - largura - folga)" in corpo, (
        'the last column compensation changed its rule')


def test_compensacao_desconta_a_folga_da_tabela():
    """
    When the table is already wider than the box, shrinking a column does not open a gap.

    Measured in Chrome on 2026-10-09: table of 2939px in a 2839px box; shrinking "Command Tree" by 150px made Alerts
    grow
    150px for no reason, and Alerts did not shrink even with 220px to spare.
    """
    assert "folga = Math.max(0, tabela.offsetWidth - caixa)" in _JS_COLUNAS_CORE, (
        'the click no longer measures how much the table exceeds the box')
    corpo = _corpo_do_mousemove()
    assert "ultimaIni - folga" in corpo, (
        "a ultima coluna deixou de poder usar a folga ao encolher")


def test_ultima_coluna_nao_encolhe_abaixo_do_que_ocupa():
    """
    Shrinking the last column itself would open a gap the browser would spread among the others, reproducing the jump.
    """
    corpo = _corpo_do_mousemove()
    assert "alvo === ultima" in corpo and "largura < ultimaIni - folga" in corpo, (
        "a ultima coluna voltou a poder encolher abaixo da largura da caixa")


def test_o_mesmo_nucleo_segue_nas_duas_telas():
    """The fix only holds if both screens keep using this core."""
    import io
    import os
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def fonte(caminho):
        with io.open(os.path.join(raiz, caminho), encoding="utf-8") as fh:
            return fh.read()
    assert "JS_COLUNAS_AJUSTAVEIS" in fonte("src/controllers/server_controller.py")
    assert "_JS_COLUNAS_CORE" in fonte("src/exporters/html_report.py")
    assert "<colgroup>" in fonte("src/controllers/server_controller.py"), (
        'the Manager lost the colgroup the drag reads the variables from')
    assert "<colgroup>" in fonte("src/exporters/web_assets.py"), (
        'the report lost the colgroup the drag reads the variables from')

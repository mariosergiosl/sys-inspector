# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_html_injection_anchor.py
# DESCRIPTION: Protects against the trap of injecting content at the "<body>" string of the report.
#
# A regression found in use: server mode started inserting a back link right after "<body>". That sequence also exists
# INSIDE the report JavaScript, in the print function (win.document.write('</head><body>')), and the replacement caught
# the
# wrong occurrence. The link went inside a JS string, whose single quotes closed the string in the middle, breaking the
# syntax of the WHOLE script: no function was defined and the tabs, the filters and the tree stopped working.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

import pytest

from src.exporters.web_assets import HTML_TEMPLATE, JS_BLOCK

SERVER = os.path.join("src", "controllers", "server_controller.py")
# [2026-08-19, C-134] live_controller.py left together with the removed modes. The guard still holds for the server,
# which
# is what renders the report now.


@pytest.fixture(scope="module")
def fontes():
    return {
        "server": io.open(SERVER, encoding="utf-8").read(),
    }


def test_body_string_also_exists_inside_the_script():
    """
    Documents the cause: "<body>" is not unique in the report, it also appears inside the JavaScript. That is why
    replacing
    at that sequence is unsafe.
    """
    assert "<body>" in JS_BLOCK


def test_no_controller_injects_on_the_body_string(fontes):
    """No controller may anchor an injection at "<body>"."""
    for nome, codigo in fontes.items():
        assert "replace('<body>'" not in codigo, nome
        assert 'replace("<body>"' not in codigo, nome


def test_controllers_use_a_markup_only_anchor(fontes):
    """
    The anchor used exists only in the report markup, never inside the script, so the injection cannot corrupt the
    JavaScript.
    """
    ancora = '<div class="sticky-wrapper">'
    assert ancora in HTML_TEMPLATE
    assert ancora not in JS_BLOCK
    for nome, codigo in fontes.items():
        assert 'sticky-wrapper' in codigo, nome


def test_anchor_appears_once_in_the_template():
    """The anchor is unique, so the injection happens in a single place."""
    assert HTML_TEMPLATE.count('<div class="sticky-wrapper">') == 1


def test_title_bar_comes_right_after_the_menu():
    """[F-512] Report and executive page: menu, title, and only then the bars of the capture."""
    from src.controllers import server_controller as sc
    from src.exporters import html_report
    assert HTML_TEMPLATE.count(html_report.MARCA_BARRAS_DA_CAPTURA) == 1
    assert html_report.MARCA_BARRAS_DA_CAPTURA not in JS_BLOCK
    pagina = sc.barras_do_relatorio(HTML_TEMPLATE, "<nav>MENU</nav>", "BARRAS")
    ordem = [pagina.index(x) for x in ("<nav>MENU", '<div class="hdr">', "<h1>", "{HOSTNAME}</div>",
                                       "BARRAS", 'class="inv-toggle"')]
    assert ordem == sorted(ordem), ordem
    assert pagina.count("BARRAS") == 1
    with open(html_report.__file__.replace(".pyc", ".py"), encoding="utf-8") as arq:
        fonte = arq.read()
    executivo = fonte[fonte.index("def gerar_relatorio_executivo"):]
    assert executivo.index("<h1>%s</h1>") < executivo.index(html_report.ANCORA_EXECUTIVO)


def test_report_javascript_stays_parseable_after_injection():
    """
    Simulates the injection over the report skeleton and checks that the script block stays intact: the same number of
    single quotes and no foreign markup inside it.
    """
    ancora = '<div class="sticky-wrapper">'
    link = ("<a href='/' style=\"position:fixed\">&larr; Fleet</a>")
    pagina = HTML_TEMPLATE.replace("{JS_BLOCK}", JS_BLOCK)
    injetada = pagina.replace(ancora, link + ancora, 1)

    inicio = injetada.index("<script")
    fim = injetada.index("</script>")
    script = injetada[inicio:fim]

    assert "Fleet</a>" not in script, 'the link leaked into the script'
    assert script.count("'") % 2 == 0, 'unbalanced single quotes in the script'

# ==============================================================================
# FILE: tests/test_tela_principal_colunas_do_agente.py
# DESCRIPTION: [AUD-234, AUD-235] Agent and action columns of the main screen:
#              the silent-agent age and the tag filter hint follow the screen
#              language, and at 1280x800 the action buttons and the command queue
#              counter stay on one line (the compact mode clips a second line).
#
# AUTHOR: Mario Luz
# ==============================================================================
"""Agent and action columns of the main screen."""

import io
import os
import re

from src.core import i18n

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FONTE = io.open(os.path.join(RAIZ, "src", "controllers", "server_controller.py"),
                encoding="utf-8").read()


def test_idade_do_agente_mudo_nos_dois_idiomas():
    """[AUD-234] 'desde ha 5 min' stayed in Portuguese on the English screen and without accent."""
    assert "servidor'>desde ha %s</div>" in FONTE
    html = "<div title='x'>desde ha 5 min</div>"
    assert ">for 5 min<" in i18n.traduzir_html(html, "en")
    assert ">desde h\u00e1 5 min<" in i18n.traduzir_html(html, "pt-BR")


def test_dica_do_filtro_por_etiqueta_em_ingles():
    """[AUD-234] The tag badge title ended in '(filtrar)' on the English screen."""
    assert "title='%s: %s (filtrar)'" in FONTE
    html = "<a class='selo-etiqueta' title='area: lab (filtrar)'>lab</a>"
    assert "title='area: lab (filter)'" in i18n.traduzir_html(html, "en")
    assert "(filtrar)" in i18n.traduzir_html(html, "pt-BR")


def _larguras_ate_1400():
    bloco = FONTE.split("@media (max-width: 1400px)", 1)[1].split("}}", 1)[0]
    return dict((k, int(v)) for k, v in re.findall(r"--m-w-([a-z]+):\s*(\d+)px", bloco))


def test_coluna_de_acao_cabe_os_botoes_em_1280():
    """
    [AUD-235] Measured at 1280x800 on 2026-12-14: the 7 buttons and the counter take
    261px; with 230px the counter went to a second line, clipped in compact mode, and
    the table was 35px wider than the screen. The sum stays at 1235px.
    """
    larguras = _larguras_ate_1400()
    assert larguras["act"] >= 265, larguras
    assert sum(larguras.values()) <= 1235, larguras
    assert larguras["host"] >= 180, larguras


def test_contador_da_fila_junto_dos_botoes():
    """[AUD-235] The counter is inside the no-wrap span of the buttons, not after it."""
    trecho = FONTE.split("class='btn-ico btn-warn' title='Reiniciar o agente", 1)[1]
    assert trecho.index("{cmd_badge}") < trecho.index("</span>")

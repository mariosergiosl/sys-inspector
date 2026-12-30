# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_tecnica_e_enderecos_escapados.py
# DESCRIPTION: [F-708, F-725, F-768] The technique of a finding only becomes an address in the
#              format of the catalogue, and every address of the calendar goes escaped to the page.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import time

import pytest

from src.core import attack, calendario

AGORA = time.time()
HOSTIL = "x'\"></script></title></textarea><b data-prova=1>&lt;i data-prova=1&gt;"


def marcas(pagina):
    """Tags that came from the text; the leading "<" escaped is only text."""
    return ["<b data-prova"] if "<b data-prova" in pagina else []


@pytest.mark.parametrize("ruim", [HOSTIL, "T1055'", "T1055\n", "T105", "t1055", 5, ["T1055"], {"a": 1}])
def test_tecnica_so_no_formato_do_catalogo(ruim):
    """[F-708, F-725] FAILS on 6a05f87."""
    from src.controllers.server_controller import _selo_attck
    assert attack.technique_url(ruim) == "" and attack.describe(ruim) is None
    assert attack.used_techniques([{"technique": ruim}, {"technique": "T1055"}]) == ["T1055"]
    selo = _selo_attck(ruim)
    assert "href" not in selo and marcas(selo) == []
    assert "href='https://attack.mitre.org/techniques/T1055/012/'" in _selo_attck("T1055.012")
    assert "e valido" not in _selo_attck("T9999")


def test_enderecos_do_calendario_escapados():
    """[F-768] FAILS on 6a05f87: the address went into the page as the function returned it."""
    def ruim(*_a):
        return "/x?a=1&b=" + HOSTIL
    linhas = [{"id": n, "agent_uuid": HOSTIL, "captured_at": AGORA - 600 + n, "collected_at": AGORA - 600 + n,
               "capture_type": "chaos" if n == 3 else "full", "findings_summary": {"High": 1 + n % 2}} for n in range(5)]
    itens = calendario.preparar(linhas, {HOSTIL: HOSTIL})
    dia = calendario._dia(AGORA - 600)
    eventos = [{"agent_uuid": "a", "type": "x", "severity": "High", "subject": "s", "corrected_ts": AGORA, "capture_id": 1}] * 4
    paginas = [calendario.render_mes(dia.year, dia.month, calendario.resumir_dias(itens), ruim, ruim, True),
               calendario.render_lista_do_dia(dia, itens, lambda tipo: "", ruim, link_diff=ruim, hora=None, link_hora=ruim),
               calendario.render_horas(itens, ruim, 3), calendario.render_horas_achados(eventos, ruim, 3),
               calendario.render_repeticao(eventos, ruim)]
    for pagina in paginas:
        assert "&amp;b=" in pagina and marcas(pagina) == []

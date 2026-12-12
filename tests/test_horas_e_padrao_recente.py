# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_horas_e_padrao_recente.py
# DESCRIPTION: Locks the hour strip in the list of events of the day (requested on 2026-10-10: the same hour filter bar
#              on
# this screen) and the RECENT pattern of the host in the capture calendar (F-265).
#
# WHY: The pattern was the most common total of the MONTH. Measured on 2026-10-10: the first clean captures of .161,
#      right
# after removing planted artifacts, came out "outside the pattern" because the month was still dominated by the previous
# state.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import datetime
import io
import os
import re

from src.core import calendario

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ONTEM = datetime.datetime(2026, 10, 9, 17, 0, 0).timestamp()


def _cap(i, ts, resumo):
    return {"id": i, "agent_uuid": "o", "collected_at": ts + 2,
            "captured_at": ts, "capture_type": "full",
            "findings_summary": resumo}


def test_estado_limpo_novo_deixa_de_ser_fora_do_padrao():
    """
    FAILS on the previous version: a hundred dirty captures yesterday (C2 A2) and, the next day, after more than 24 h,
    clean captures (A1). With the month pattern, the clean ones came out 'outside the pattern'.
    """
    sujas = [_cap(i, ONTEM + 36 * i, {"Critical": 2, "High": 2})
             for i in range(100)]
    amanha = ONTEM + 36 * 99 + 25 * 3600
    limpas = [_cap(200 + i, amanha + 300 * i, {"High": 1}) for i in range(6)]
    itens = {i["id"]: i for i in calendario.preparar(sujas + limpas)}
    assert not any(itens[200 + i]["fora_do_padrao"] for i in range(6))


def test_mudanca_dentro_das_24h_continua_fora_do_padrao():
    """
    Inside the window, the previous state is still the pattern: the first different capture lights up, as it should.
    """
    sujas = [_cap(i, ONTEM + 36 * i, {"Critical": 2, "High": 2})
             for i in range(20)]
    diferente = _cap(99, ONTEM + 36 * 20, {"High": 1})
    itens = {i["id"]: i for i in calendario.preparar(sujas + [diferente])}
    assert itens[99]["fora_do_padrao"]
    assert itens[99]["padrao"] == 4


def test_sem_capturas_suficientes_nao_ha_padrao():
    itens = calendario.preparar([_cap(1, ONTEM, {"High": 9}),
                                 _cap(2, ONTEM + 36, {"High": 1})])
    assert not any(i["fora_do_padrao"] for i in itens)


def _ev(ts, tipo, sev="", subject="", uuid="a"):
    return {"agent_uuid": uuid, "type": tipo, "severity": sev,
            "subject": subject, "corrected_ts": ts, "capture_id": 1}


def test_faixa_de_horas_da_linha_do_tempo():
    """
    Same design as the capture calendar strip: 24 columns, the repeated finding counts once per hour, and each hour is
    a link.
    """
    eventos = ([_ev(ONTEM + i, "finding.raised", "Critical", "evil-cron")
                for i in range(30)]
               + [_ev(ONTEM + 3600 + i, "process.start", subject="bash")
                  for i in range(5)])
    html = calendario.render_horas_achados(eventos, lambda h: "/h/%s" % h)
    assert len(re.findall(r"class='cal-hora(?: sel)?'", html)) == 24
    assert "/h/17" in html and "/h/18" in html
    assert "Critico: 1 achado(s) distintos nesta hora" in html
    assert "class='ajuda'" in html
    # Measured on 2026-10-10: the 18h hour of .161 had 3140 events. The help must not promise that the hour list fits
    # whole.
    assert "cabe inteira" not in html


def test_a_lista_do_dia_tem_a_faixa_e_a_hora_restringe():
    with io.open(os.path.join(RAIZ, "src/controllers/server_controller.py"),
                 encoding="utf-8") as fh:
        corpo = fh.read().split("def _serve_timeline(")[1].split(
            "\n    def ")[0]
    assert "calendario.render_horas_achados(" in corpo
    assert "desde = inicio_dia + hora_ev * 3600" in corpo
    assert 'params.append(("hora", hora_ev))' in corpo, (
        'the type filters must keep the chosen hour')
    assert "faixa_horas + barras + topo" in corpo

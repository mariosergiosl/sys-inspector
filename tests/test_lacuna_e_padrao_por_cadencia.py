# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_lacuna_e_padrao_por_cadencia.py
# DESCRIPTION: Gap and pattern of the calendar when the agent cadence changes.
#
# WHY: Measured on the screenshots of 2026-10-10, with the agents just moved to idle mode (one capture every 300 s)
#      after a
# whole day at ~35 s:
# - every capture came out "gap 5min", because the typical interval was the median of the whole period, stuck at 35 s
# (F-274);
# - every capture came out "outside the pattern", because the 24 h reference counted hundreds of captures of the old
#   state
# against a few of the new one (F-275);
# - the test scenario capture entered the reference of the following ones.
# And the hour strip cut the letter of Critical (F-276).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import datetime

from src.core import calendario

ONTEM = datetime.datetime(2026, 10, 9, 8, 0, 0).timestamp()


def _cap(i, ts, resumo, tipo="full"):
    return {"id": i, "agent_uuid": "g", "collected_at": ts + 2,
            "captured_at": ts, "capture_type": tipo,
            "findings_summary": resumo}


def _dia_35s_depois_ocioso(resumo_antes, resumo_depois, n_antes=300,
                           n_depois=12):
    """One day every 35 s and, right after, captures every 300 s."""
    antes = [_cap(i, ONTEM + 35 * i, resumo_antes) for i in range(n_antes)]
    inicio = ONTEM + 35 * n_antes
    depois = [_cap(1000 + i, inicio + 300 * (i + 1), resumo_depois)
              for i in range(n_depois)]
    return {c["id"]: c for c in calendario.preparar(antes + depois)}


def test_modo_ocioso_nao_vira_lacuna_em_toda_captura():
    """REPROVA A 1.4.1: as doze capturas de 300 s saiam todas como lacuna."""
    itens = _dia_35s_depois_ocioso({"High": 1}, {"High": 1})
    lacunas = [i for i in range(1000, 1012) if itens[i]["lacuna_antes"]]
    assert lacunas, 'the cadence change is a fact and marks the first ones'
    assert len(lacunas) <= 3, lacunas
    assert not any(itens[i]["lacuna_antes"] for i in range(1004, 1012))


def test_lacuna_de_verdade_continua_acusada_no_modo_ocioso():
    """One hour stopped in the middle of the 300 s cadence is a gap."""
    caps = [_cap(i, ONTEM + 300 * i, {"High": 1}) for i in range(10)]
    caps.append(_cap(50, ONTEM + 300 * 9 + 3600, {"High": 1}))
    itens = {c["id"]: c for c in calendario.preparar(caps)}
    assert itens[50]["lacuna_antes"]
    assert itens[50]["lacuna_s"] == 3600
    assert not any(itens[i]["lacuna_antes"] for i in range(10))


def test_poucos_intervalos_nao_bastam_para_acusar_lacuna():
    caps = [_cap(1, ONTEM, {}), _cap(2, ONTEM + 3600, {})]
    assert not any(c["lacuna_antes"] for c in calendario.preparar(caps))


def test_estado_novo_vira_padrao_qualquer_que_seja_a_cadencia():
    """
    FAILS on 1.4.1: three hundred captures of 35 s with A4 and, right after, captures of 300 s with A1: all the 300 s
    ones
    came out outside the pattern.
    """
    itens = _dia_35s_depois_ocioso({"High": 4}, {"High": 1})
    assert itens[1000]["fora_do_padrao"], "a primeira diferente acende"
    assert not any(itens[i]["fora_do_padrao"] for i in range(1007, 1012))


def test_captura_do_cenario_nao_entra_no_padrao_das_seguintes():
    """
    The scenario is abnormal on purpose: it comes out outside the pattern itself, but three consecutive scenario
    captures do
    not make its state the normal one.
    """
    caps = [_cap(i, ONTEM + 300 * i, {"High": 1}) for i in range(4)]
    caps += [_cap(10 + i, ONTEM + 1200 + 60 * i, {"Critical": 3, "High": 4},
                  tipo="chaos") for i in range(3)]
    caps.append(_cap(20, ONTEM + 1500, {"Critical": 3, "High": 4}))
    itens = {c["id"]: c for c in calendario.preparar(caps)}
    assert itens[10]["fora_do_padrao"]
    assert itens[20]["fora_do_padrao"]
    assert itens[20]["padrao"] == 1
    assert itens[20]["padrao_n"] == 4


def test_faixa_da_hora_nao_corta_a_letra():
    """REPROVA A 1.4.1: a regra min-width:0 deixava o pedaco estreito do
    Critico encolher ate a letra sumir."""
    assert ".cal-hora .cal-faixa span{min-width:0}" not in calendario.CSS
    assert ".cal-hora .cal-faixa span{min-width:max-content;flex-shrink:0}" \
        in calendario.CSS

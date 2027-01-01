# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_cortes_da_linha_do_tempo.py
# DESCRIPTION: Timeline events (F-678, F-679, F-686, F-687), compliance findings (F-677) and UDP
#              messages (F-691): what is cut is said, and nothing takes the place of another.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import hashlib
import time

import pytest

from src.core import events, saida_cef, scap


def _rodada(comuns, em_uso):
    regras = [{"id": "c%d" % i, "resultado": "fail", "severidade": "high", "titulo": ""} for i in range(comuns)]
    regras += [{"id": "u%d" % i, "resultado": "fail", "severidade": "low", "titulo": ""} for i in range(em_uso)]
    return {"situacao": "concluido", "perfil": {"id": "p"}, "regras": regras,
            "cruzamentos": [{"regra": "u%d" % i, "observado": "x", "pids": [1], "total": 1} for i in range(em_uso)]}


def test_achado_de_conformidade_em_uso_vem_primeiro_e_o_corte_e_dito():
    """[F-677] FAILS on 6a05f87: 40 rules without execution hid the ones seen running."""
    itens = [f.to_dict() for f in scap.achados(_rodada(45, 3))]
    assert [f["target"] for f in itens[:3]] == ["u0", "u1", "u2"] and len(itens) == 41
    assert itens[-1]["evidence"]["fora"] == 8 and itens[-1]["severity"] == "Medium"
    assert [f.to_dict() for f in scap.achados(_rodada(0, 42))][-1]["severity"] == "High"
    assert len(scap.achados(_rodada(40, 0))) == 40


# ------------------------------------------------------------------------------
# Events
# ------------------------------------------------------------------------------
def test_mesma_conexao_em_dois_processos_sao_dois_eventos(tmp_path):
    """[F-678] FAILS on 6a05f87."""
    agora = time.time()
    dados = {"timestamp": agora - 5, "processes": {
        str(p): {"pid": p, "ppid": 1, "cmd": "/usr/bin/x", "uid": 5, "start_ticks": p, "connections": ["-> 192.0.2.9:443"]}
        for p in (10, 11)},
        "findings": [{"title": "igual", "severity": "High", "source": "x", "target": a} for a in ("/a", "/b")]}
    loja = events.EventStore(str(tmp_path / "e.db"))
    lista = events.events_from_capture(dados, "u", 1)
    n = loja.add(lista)
    assert n == len(lista) and loja.add(lista) == 0
    tipos = [e["type"] for e in loja.timeline(limit=50)]
    assert tipos.count(events.EV_CONNECTION) == 2 and tipos.count(events.EV_FINDING) == 2


def test_inicio_do_processo_guardado_antes_nao_repete():
    """The identity of a process already stored by an earlier version does not change."""
    ev = events.make_event(5.0, events.EV_PROCESS_START, "u", "cmd", {"pid": 7, "start_id": "b|7|ticks:9"})
    antiga = "|".join(["b|7|ticks:9", events.EV_PROCESS_START, "u", "cmd"])
    assert events.event_fingerprint(ev) == hashlib.sha256(antiga.encode()).hexdigest()[:32]


@pytest.mark.parametrize("desvio,futuro", [(-86400.0 * 365, 0), (0.0, 7200)])
def test_evento_nao_fica_depois_do_recebimento(tmp_path, desvio, futuro):
    """[F-679] FAILS on 6a05f87: the events of one host took the top of the timeline for a year."""
    agora = time.time()
    loja = events.EventStore(str(tmp_path / "e.db"))
    loja.add([events.make_event(agora + futuro, "x", "mau", "s", {"a": 1}, clock_offset=desvio),
              events.make_event(agora + 86400, "x", "certo", "s", clock_offset=86400.0 + 5)])
    lidos = dict((e["agent_uuid"], e) for e in loja.timeline(limit=9))
    assert abs(lidos["mau"]["corrected_ts"] - agora) < 60 and lidos["mau"]["detail"]["clock_refused"] > agora + 300
    assert lidos["mau"]["detail"]["a"] == 1 and "clock_refused" not in lidos["certo"]["detail"]


@pytest.mark.parametrize("desvio", [5e9, -5e9, float("inf"), float("-inf"), float("nan"), 86400.0 * 40])
def test_desvio_implausivel_e_recusado_e_dito(tmp_path, desvio):
    """[F-679] FAILS on 5ec8d2e: an offset of 5e9 took the event to 1868, with no word about it."""
    agora = time.time()
    loja = events.EventStore(str(tmp_path / "e.db"))
    assert loja.add([events.make_event(agora - 60, "x", "u", "s", clock_offset=desvio)]) == 1
    lido, = loja.timeline(limit=9)
    assert abs(lido["corrected_ts"] - (agora - 60)) < 5 and "clock_refused" in lido["detail"]
    assert lido["clock_offset"] == 0 and events.corrected_ts(lido) == lido["corrected_ts"]


def test_entrega_atrasada_e_relogio_de_1970_continuam_com_a_data(tmp_path):
    """[F-679] A capture kept for 40 days by the agent, and a clock in 1970 that says so, are not refused."""
    agora = time.time()
    loja = events.EventStore(str(tmp_path / "e.db"))
    loja.add([events.make_event(agora - 40 * 86400, "x", "tarde", "s", clock_offset=12.0),
              events.make_event(3600.0, "x", "bateria", "s", clock_offset=7200.0 - agora, observed_at=7100.0)])
    lidos = dict((e["agent_uuid"], e) for e in loja.timeline(limit=9))
    assert abs(lidos["tarde"]["corrected_ts"] - (agora - 40 * 86400 - 12)) < 1
    assert abs(lidos["bateria"]["corrected_ts"] - (agora - 3600)) < 1
    assert not any("clock_refused" in e["detail"] for e in lidos.values())


def test_processos_da_captura_tem_teto_por_usuario_e_o_corte_e_dito():
    """[F-686] FAILS on 6a05f87: one user put 20,000 rows per capture on the timeline."""
    processos = dict((str(i), {"pid": i, "cmd": "/tmp/x%d" % i, "uid": 1000}) for i in range(3, 12000))
    processos["1"] = {"pid": 1, "cmd": "/tmp/raiz", "uid": 0}
    processos["2"] = {"pid": 2, "cmd": "/tmp/outro", "uid": 1001}
    lista = events.events_from_capture({"timestamp": 100.0, "processes": processos}, "u", 1)
    inicios = [e for e in lista if e["type"] == events.EV_PROCESS_START]
    assert len(inicios) == events.MAX_POR_CAPTURA
    assert set(["/tmp/raiz", "/tmp/outro"]) <= set(e["subject"] for e in inicios)
    assert any(e["detail"].get("omitted") == 11999 - events.MAX_POR_CAPTURA and "processo(s)" in e["subject"] for e in lista)


def test_conexoes_e_diferencas_fora_da_linha_sao_ditas():
    """[F-687] FAILS on 6a05f87: the cut said nothing."""
    lista = events.events_from_capture({"timestamp": 100.0, "processes": {
        "5": {"pid": 5, "cmd": "x", "uid": 0, "connections": ["-> 192.0.2.%d:1" % i for i in range(14)]}}}, "u", 1)
    assert [e["detail"]["omitted"] for e in lista if "conexao(oes)" in e["subject"]] == [4]

    def cap(ts, pids):
        return {"timestamp": ts, "boot_id": "b", "processes": dict(
            (str(p), {"pid": p, "ppid": 1, "cmd": "/usr/bin/p%d" % p, "start_ticks": p}) for p in pids)}
    lista = events.events_inferred_from_series(cap(1.0, range(1, 260)), cap(2.0, [1]), "u", 2)
    assert [e["detail"]["omitted"] for e in lista if e["detail"]["o_que"] == "diferencas fora da linha do tempo"] == [58]


def test_mensagem_udp_cortada_diz_quanto_ficou_fora():
    """[F-691] FAILS on 6a05f87."""
    inteira = b"CEF:0|a|b|c|d|e|5|cs1=" + b"\\\\" * 6000
    saida = saida_cef.caber_no_udp(inteira)
    corpo, marca = saida.rsplit(b" siCutBytes=", 1)
    assert len(saida) <= saida_cef.MAXIMO_UDP and int(marca) == len(inteira) - len(corpo) and not corpo.endswith(b"\\")
    assert saida_cef.caber_no_udp(b"curta") == b"curta"

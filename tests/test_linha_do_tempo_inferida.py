# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_linha_do_tempo_inferida.py
# DESCRIPTION: [C-156] The timeline gains what only the comparison with the previous
#              capture of the same agent shows: a process that ended, a process that
#              changed its command line or executable, a finding that stopped showing.
#              Each event is declared as inference, with the interval between the two
#              captures, and nothing is persisted beyond the events.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core import events as E


def _cap(ts, procs, achados=()):
    return {"timestamp": ts,
            "processes": dict((str(p["pid"]), p) for p in procs),
            "findings": list(achados)}


def _p(pid, cmd, inicio, **extra):
    p = {"pid": pid, "ppid": 1, "cmd": cmd, "start_ticks": inicio, "exe_path": "/usr/bin/" + cmd.split()[0],
         "uid": 1000, "username": "ana"}
    p.update(extra)
    return p


A = _cap(1000.0, [_p(10, "sshd", 50), _p(20, "nc -l 4444", 900), _p(30, "bash", 800)],
         [{"fingerprint": "f1", "source": "heuristic", "title": "Reverse shell", "severity": "High",
           "target": "pid 20"}])
B = _cap(1600.0, [_p(10, "sshd", 50), _p(30, "[kworker/0:1]", 800, exe_path="/usr/bin/bash")])


def _por_tipo(eventos):
    return dict((e["detail"]["o_que"], e) for e in eventos)


def test_processo_encerrado_alterado_e_achado_sumido():
    ev = E.events_inferred_from_series(A, B, "ag", capture_id=8, capture_id_anterior=7)
    por = _por_tipo(ev)
    assert sorted(por) == ["achado deixou de aparecer", "processo alterado", "processo encerrado"]
    assert por["processo encerrado"]["subject"] == "nc -l 4444"
    assert por["processo alterado"]["detail"]["mudancas"] == ["cmd"]
    assert por["processo alterado"]["severity"] == "Medium"
    assert por["processo alterado"]["detail"]["antes"]["cmd"] == "bash"
    assert por["achado deixou de aparecer"]["detail"]["severidade_anterior"] == "High"
    for e in ev:
        assert e["type"] == E.EV_INFERRED and e["ts"] == 1600.0 and e["capture_id"] == 8
        assert e["detail"]["inferencia"] == "serie" and e["detail"]["entre"] == [1000.0, 1600.0]
        assert e["detail"]["captura_anterior"] == 7


def test_capturas_iguais_nao_geram_nada():
    assert E.events_inferred_from_series(A, A, "ag") == []


def test_kworker_que_troca_de_nome_nao_e_alteracao():
    """In 2026-12-23, 35 thousand of 64 thousand inferred events were this, with medium severity."""
    k = dict(ppid=2, exe_path="", uid=0, username="root")
    antes = _cap(1000.0, [_p(70, "kworker/u5:0-flush-8:0", 5, **k), _p(71, "bash", 6)])
    depois = _cap(1600.0, [_p(70, "kworker/u5:0-events_unbound", 5, **k), _p(71, "kworker/u5:9", 6)])
    ev = E.events_inferred_from_series(antes, depois, "ag")
    assert [(e["detail"]["pid"], e["severity"]) for e in ev] == [(71, "Medium")]
    # A thread of the kernel that gains an executable, or changes parent, is still reported.
    for extra in ({"exe_path": "/tmp/x"}, {"ppid": 1}):
        depois = _cap(1600.0, [_p(70, "kworker/u5:0-x", 5, **dict(k, **extra)), _p(71, "bash", 6)])
        assert [e["detail"]["pid"] for e in E.events_inferred_from_series(antes, depois, "ag")] == [70]


def test_ordem_invertida_ou_sem_processos_nao_infere():
    assert E.events_inferred_from_series(B, A, "ag") == []
    assert E.events_inferred_from_series(_cap(1, []), B, "ag") == []
    assert E.events_inferred_from_series(None, B, "ag") == []


def test_tipo_no_vocabulario_fechado():
    assert E.EV_INFERRED in E.TIPOS


def test_serie_guarda_a_ultima_e_compara_com_a_seguinte():
    lidas = []
    serie = E.SerieDeCapturas(lambda ag, sid: lidas.append((ag, sid)) or None)
    assert serie.eventos("ag", 7, A) == []          # first capture: nothing to compare
    ev = serie.eventos("ag", 8, B)
    assert len(ev) == 3 and lidas == [("ag", 7)]     # second came from memory, not from the database


def test_serie_busca_no_banco_depois_de_reiniciar():
    serie = E.SerieDeCapturas(lambda ag, sid: (7, A) if (ag, sid) == ("ag", 8) else None)
    ev = serie.eventos("ag", 8, B)
    assert len(ev) == 3 and ev[0]["detail"]["captura_anterior"] == 7


def test_serie_isola_os_agentes_e_ignora_captura_antiga_reenviada():
    serie = E.SerieDeCapturas(lambda ag, sid: None)
    serie.eventos("a1", 7, A)
    assert serie.eventos("a2", 8, B) == []
    assert serie.eventos("a1", 5, B) == []           # id older than the kept one: no inference


def test_serie_resiste_a_falha_do_carregador():
    def quebra(ag, sid):
        raise RuntimeError("banco fora")
    assert E.SerieDeCapturas(quebra).eventos("ag", 8, B) == []


def test_compactar_guarda_so_o_necessario():
    c = E.compactar_para_serie({"timestamp": 5, "processes": {"1": dict(_p(1, "x", 1), memory_maps=["a"] * 1000)},
                                "findings": [{"fingerprint": "f", "evidence": {"big": "x" * 1000}, "title": "t"}]})
    assert "memory_maps" not in c["processes"]["1"] and "evidence" not in c["findings"][0]


def test_linha_da_tela_diz_que_e_inferencia():
    from src.controllers.server_controller import _linha_de_inferencia
    ev = E.events_inferred_from_series(A, B, "ag")
    html = _linha_de_inferencia(_por_tipo(ev)["processo alterado"]["detail"])
    assert "processo alterado" in html and "cmd" in html and "medido" in html
    assert _linha_de_inferencia({"pid": 3}) == ""


def test_servidor_soma_os_inferidos_na_chegada():
    import inspect
    from src.controllers import server_controller as S
    from src.controllers import depois_de_gravar
    fonte = inspect.getsource(S)
    assert "self.c.serie.eventos(agent_uuid, snap_id, dados, desvio)" in inspect.getsource(depois_de_gravar)
    assert '"inferred.series"' in fonte

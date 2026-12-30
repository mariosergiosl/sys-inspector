# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_perdas_contadas_entre_capturas.py
# DESCRIPTION: [F-597, F-600, F-602, F-603, F-604, F-607] What the agent does not keep of the
#              probe events is counted and shown, and the arguments and the user of an event
#              go to the right record.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import collections
import os
import threading
from types import SimpleNamespace

import pytest

from src.collectors import process_tree as P
from src.collectors import tetos_da_captura as T
from src.core import i18n
from src.core import vigilancia as V
from src.exporters import html_report as H

E = pytest.importorskip("src.core.engine", reason="the engine needs the probe library (Linux only)")


@pytest.fixture
def motor(monkeypatch):
    monkeypatch.setitem(P._TETOS, "atual", T.Tetos([]))
    monkeypatch.setattr(P.ProcessNode, "update_static_info", lambda self: None)
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    m.lock, m.tree, m.em_janela, m.modo = threading.RLock(), P.ProcessTree(), True, V.MODO_CONTINUO
    m.vigilancia, m.eventos_perdidos = V.Vigilancia(), 0
    m._args_pendentes = collections.OrderedDict()
    m._contar = lambda *a: None
    return m


def _evento(tipo, pid=10, nome=b"", **extra):
    campos = dict(type_id=tipo, pid=pid, ppid=1, comm=b"prog", uid=1000, prio=0, loginuid=1000,
                  mem_peak_rss=0, filename=nome, proto=0, valor=0)
    campos.update(extra)
    return SimpleNamespace(**campos)


def _args(pid, texto=b"-x"):
    return SimpleNamespace(pid=pid, mais=0, args=texto.ljust(4 * E.TAMANHO_DO_ARGUMENTO, b"\0"))


def _aviso(bloco, idioma="en"):
    antes = i18n.atual()
    try:
        i18n.definir(idioma)
        return H.render_eventos_entre_capturas(bloco)
    finally:
        i18n.definir(antes)


@pytest.mark.parametrize("tipo, prio, lista", [
    (b"H", 0, "time_changes"), (b"V", 0, "special_files"), (b"F", 0, "setid_changes")])
def test_nome_acima_do_teto_do_processo_e_contado(motor, tipo, prio, lista):
    """FAILS on 6a05f87: above 50 names nothing was kept and nothing was said."""
    for i in range(T.MAX_POR_PROCESSO + 30):
        motor._trata_evento_bpf(_evento(tipo, nome=b"/home/ana/%d" % i, prio=prio))
    no = motor.tree.nodes[10]
    assert len(getattr(no, lista)) == T.MAX_POR_PROCESSO and no.cut_counts == {lista: 30}
    tela = H._render_probe_signals(no)
    assert "/home/ana/199" in tela and "/home/ana/201" not in tela and "e mais 800 na captura" in tela


def test_mais_de_mil_textos_pendentes_nao_apagam_os_que_ainda_esperam(motor, monkeypatch):
    """FAILS on 6a05f87: the 1,026th text without its execution erased all of them."""
    monkeypatch.setattr(motor, "backend", SimpleNamespace(evento=lambda canal, dados: dados,
                                                          bytes_do_campo=lambda ev, c, n: ev.args), raising=False)
    for pid in range(1, 1100):
        motor._handle_args_event(_args(pid))
    assert motor._args_pendentes[1090] == "-x" and motor._args_pendentes[50] == "-x"
    monkeypatch.setattr(E, "MAX_ARGS_PENDENTES", 1099)
    motor._handle_args_event(_args(5000))
    assert 1 not in motor._args_pendentes and 2 in motor._args_pendentes
    motor.vigilancia.registrar(V.registro_do_evento("E", 9, 1, 0, "x", "/usr/bin/x"))
    bloco = motor.recolher_vigilancia()
    assert bloco["argumentos_perdidos"] == 1 and "arguments of 1 execution(s)" in _aviso(bloco)
    assert "argumentos_perdidos" not in motor.recolher_vigilancia()


def test_argumento_que_chega_depois_de_cem_outras_execucoes():
    """FAILS on 6a05f87: only the last 50 executions were looked at."""
    v = V.Vigilancia()
    for pid in range(100, 250):
        v.registrar(V.registro_do_evento("E", pid, 1, 1000, "x", "/usr/bin/x"))
    assert v.completar_args(100, "--primeiro") and not v.completar_args(100, "--outro")
    assert v.recolher("continuo")["registros"][0]["args"] == "--primeiro"


def test_nome_de_dns_traz_o_usuario_do_processo_e_nao_o_root(motor):
    """FAILS on 6a05f87: every name was recorded with the UID 0, and used up the room of root."""
    motor.modo = V.MODO_CONTINUO
    motor._registro_de_nome("Q", SimpleNamespace(pid=os.getppid(), comm=b"dig\0"), "exemplo.org")
    motor._registro_de_nome("Q", SimpleNamespace(pid=2 ** 22 + 7, comm=b"dig\0"), "outro.org")
    vivo, morto = motor.recolher_vigilancia()["registros"]
    assert vivo["uid"] == V.uid_do_processo(os.getppid()) is not None and morto["uid"] is None


def test_sem_usuario_conhecido_nao_usa_o_lugar_de_ninguem():
    v = V.Vigilancia()
    for i in range(6000):
        v.registrar(V.registro_do_evento("Q", 5, 0, None, "dig", "%d.org" % i))
    for i in range(300):
        v.registrar(V.registro_do_evento("E", 6, 1, 0, "x", "/usr/bin/x"))
    bloco = v.recolher("continuo")
    assert sum(1 for r in bloco["registros"] if r["uid"] == 0) == 300
    assert bloco["descartados_por"][0]["uid"] is None and "user not identified: 1300" in _aviso(bloco)


def test_somas_do_modo_continuo_dizem_o_que_ficou_de_fora(monkeypatch):
    """FAILS on 6a05f87: neither count was on any screen, and the names above 50 were not counted."""
    monkeypatch.setattr(V, "MAX_PROCESSOS_SOMADOS", 1)
    v = V.Vigilancia()
    for i in range(V.MAX_ARQUIVOS_POR_PROCESSO + 9):
        v.somar(7, "x", "O", arquivo="/a/%d" % i)
    for _i in range(3):
        v.somar(8, "y", "R", 10)
    tela = _aviso(v.recolher("continuo"))
    assert "9 file opening(s) above the limit" in tela and "3 measure(s) of processes above the limit" in tela


@pytest.mark.parametrize("mentira", ["x", [1], {"a": 1}, None, float("nan"), "<b>"])
def test_contagens_de_um_agente_que_mente(mentira):
    bloco = {"modo": "continuo", "registros": [], "somados_descartados": mentira, "argumentos_perdidos": mentira,
             "somados_por_processo": {"1": {"arquivos_fora": mentira}, "2": mentira}}
    assert "<b>" not in _aviso(bloco).replace("<b style", "")

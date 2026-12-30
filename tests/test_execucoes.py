# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_execucoes.py
# DESCRIPTION: F-612. A program is executed only when the kernel says so. The request, seen at the
#              entry of execve, gives the arguments and, when refused, is an attempt.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import subprocess
import sys
import threading
import time

import pytest

from src.core import vigilancia as V

X = pytest.importorskip("src.core.execucoes")
SEGUNDO = 10 ** 9


def _p(quando, arquivo="/usr/bin/ls", pid=7, uid=1000, args="", via=False, fd=0):
    return X.Pedido(pid=pid, uid=uid, quando=quando, arquivo=arquivo, args=args, via_descritor=via, descritor=fd)


def _pronto(fila, quando, arquivo="/usr/bin/ls", pid=7):
    recebidos = []
    fila.executou(pid, quando, arquivo, recebidos.append)
    return recebidos


@pytest.mark.parametrize("pedido_antes", [True, False])
def test_pedido_e_execucao_em_qualquer_ordem(pedido_antes):
    fila = X.Execucoes()
    if pedido_antes:
        fila.pedido(_p(5, args="-l"))
    recebidos = _pronto(fila, 6)
    if not pedido_antes:
        assert recebidos == []
        fila.pedido(_p(5, args="-l"))
    assert [p.args for p in recebidos] == ["-l"]
    assert fila.recusados(100 * SEGUNDO) == [] and not fila._por_dono


def test_pedido_recusado_nao_da_os_argumentos_a_execucao_seguinte():
    """The arguments of a refused request belong to it, not to the program executed later."""
    fila = X.Execucoes()
    fila.pedido(_p(1, "/tmp/x", args="--falso"))
    fila.pedido(_p(2, args="-l"))
    assert [p.args for p in _pronto(fila, 3)] == ["-l"]
    assert [p.arquivo for p in fila.recusados(4)] == ["/tmp/x"]


def test_pedido_posterior_a_execucao_continua_esperando():
    fila = X.Execucoes()
    fila.pedido(_p(9, "/bin/b"))
    assert _pronto(fila, 5, "/bin/a") == []
    fila.pedido(_p(4, "/bin/a", args="1"))
    assert _pronto(fila, 10, "/bin/b")[0].quando == 9


def test_a_procura_no_path_nao_e_tentativa():
    """bash asks for the program in each folder of PATH until one exists."""
    fila = X.Execucoes()
    for i, pasta in enumerate(("/usr/local/bin", "/root/bin", "/usr/bin")):
        fila.pedido(_p(i, pasta + "/ls"))
    assert len(_pronto(fila, 5)) == 1 and fila.recusados(100 * SEGUNDO) == []


def test_recusado_so_depois_da_espera():
    fila = X.Execucoes()
    fila.pedido(_p(0, "/nao/existe"))
    assert fila.recusados(X.ESPERA_NS) == []
    assert [p.arquivo for p in fila.recusados(X.ESPERA_NS + 1)] == ["/nao/existe"] and not fila._pedidos


@pytest.mark.parametrize("pedido, arquivo, certo", [
    (_p(1, "", via=True, fd=5), "/dev/fd/5", True), (_p(1, "sub/x", via=True, fd=5), "/dev/fd/5/sub/x", True),
    (_p(1, "/abs/x", via=True, fd=5), "/abs/x", True), (_p(1, "outro", via=True, fd=5), "/dev/fd/5/x", False),
    (_p(1, ""), "/usr/bin/ls", True),               # the page was not in memory when the probe read it
    (_p(1, "/" + "a" * 254), "/" + "a" * 254, True), (_p(1, "/usr/bin/l"), "/usr/bin/ls", False)])
def test_o_caminho_liga_o_pedido_a_execucao(pedido, arquivo, certo):
    fila = X.Execucoes()
    fila.pedido(pedido)
    assert bool(_pronto(fila, 2, arquivo)) is certo


def test_um_usuario_nao_tira_o_pedido_de_outro():
    """The uids of a user namespace (100000 and on) count for who created it."""
    fila = X.Execucoes(maximo=100, dono=lambda uid: 1000 if uid >= 100000 else uid)
    fila.pedido(_p(1, pid=1, uid=0, args="de-root"))
    fila.pedido(_p(1, pid=2, uid=1001, args="de-outro"))
    for i in range(1000):
        fila.pedido(_p(2, "/nao/existe", pid=100 + i, uid=100000 + i))
    assert fila.perdidos == 1002 - 100
    assert _pronto(fila, 5, pid=1)[0].args == "de-root" and _pronto(fila, 5, pid=2)[0].args == "de-outro"
    muitos = X.Execucoes()
    for i in range(500):
        muitos.pedido(_p(i, "/nao/%d" % i))
    assert len(muitos._pedidos[7]) == X.MAX_POR_PROCESSO and muitos.perdidos == 0
    assert len(muitos.recusados(500)) == 500 - X.MAX_POR_PROCESSO


# ------------------------------------------------------------------------------
# With the probes loaded
# ------------------------------------------------------------------------------
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="loading probes needs root")
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_so_o_que_o_kernel_executou_troca_o_processo(nome, monkeypatch):
    """
    FAILS on 6a05f87: execve of a file that does not exist replaced the command line of the
    process, and gave a finding of a program running from a temporary folder.
    """
    E = pytest.importorskip("src.core.engine")
    P = pytest.importorskip("src.collectors.process_tree")
    from tests.test_programas_de_32_bits import _motor
    monkeypatch.setattr(P.ProcessNode, "update_static_info", lambda self: None)
    codigo = ("import os, sys, time\n"
              "for p in ('/tmp/nao-existe-si', '/etc/passwd'):\n"
              "    try: os.execv(p, [p, 'argumento-falso'])\n"
              "    except OSError: pass\n"
              "sys.stdin.readline()\n"
              "fd = os.open('/bin/true', os.O_RDONLY)\n"
              "os.execve(fd, ['true', 'argumento-certo'], {})\n")
    b = _motor(nome)
    b.carregar()
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    m.lock, m.tree, m.em_janela, m.secundario = threading.RLock(), P.ProcessTree(), True, None
    m.modo, m.vigilancia, m.eventos_perdidos = V.MODO_HIBRIDO, V.Vigilancia(), 0
    m._execucoes = X.Execucoes()
    try:
        # Without this filter, on a host with no name cache each event makes this process open
        # /etc/passwd, which is another event, and the reading never ends.
        b.definir_filtro(os.getpid())
        b.abrir_canais({"events": m._handle_bpf_event, "args_events": m._handle_args_event}, lambda *_a: None)

        def le(segundos):
            fim = time.time() + segundos
            while time.time() < fim:
                b.sondar(50)
        b.ajustar(1, 1)
        b.ajustar(0, 2)
        p = subprocess.Popen([sys.executable, "-c", codigo], stdin=subprocess.PIPE)
        le(2)
        no = m.tree.nodes[p.pid]
        assert no.cmd.startswith(sys.executable) and "nao-existe" not in no.cmd.split(" -c ")[0]
        assert no.exec_args.startswith("-c")
        p.stdin.write(b"\n")
        p.stdin.close()
        p.wait()
        le(1)
        m._recolher_recusadas()
        assert sorted(no.refused_execs) == ["/etc/passwd argumento-falso", "/tmp/nao-existe-si argumento-falso"]
        assert no.cmd.startswith("/dev/fd/") and no.exec_args == "argumento-certo"
        assert len(no.execveat_calls) == 1
        # Outside the window: a record of what ran, and the refused ones only counted.
        m.em_janela = False
        b.ajustar(1, 0)
        b.ajustar(0, 1)
        # setsid -f: init adopts the shell, because the descendants of the agent are not recorded.
        subprocess.check_call(["setsid", "-f", "/bin/sh", "-c",
                               "sleep 0.5; /tmp/nao-existe-si; /bin/true fora-da-janela; :"],
                              stderr=subprocess.DEVNULL)
        le(2)
        monkeypatch.setattr(X, "ESPERA_NS", 0)
        m._recolher_recusadas()
    finally:
        b.descarregar()
    bloco = m.recolher_vigilancia()
    nomes = [(r["arquivo"], r.get("args")) for r in bloco["registros"] if r["tipo"] == "E"]
    assert ("/bin/true", "fora-da-janela") in nomes
    assert not [n for n, _a in nomes if "nao-existe" in n]
    assert bloco["execucoes_recusadas"] >= 1

# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_execucoes.py
# DESCRIPTION: F-612. A program is executed only when the kernel says so. The request, seen at the
#              entry of execve, gives the arguments and, when refused, is an attempt.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import shutil
import subprocess
import sys
import tempfile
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


@pytest.mark.parametrize("especie", ["execucoes", "leituras", "pedidos"])
def test_a_fila_cheia_nao_e_percorrida(especie):
    """
    FAILS on cf301de: with 4,096 waiting, each new one went through all of them, with the lock of the
    engine. Here half of them, the oldest, are of root, which does not leave. [F-896]
    """
    perguntas = []
    fila = X.Execucoes(dono=lambda uid: perguntas.append(uid) or uid)

    def mais_um(i, uid):
        if especie == "execucoes":
            fila.executou(i, i, "/x", lambda _p: None, uid=uid)
        elif especie == "leituras":
            fila.leitura(X.Leitura(i, uid, i, [], 0, 0, 2))
        else:
            fila.pedido(_p(i, "/nao", pid=i, uid=uid))
    for i in range(X.MAX_PEDIDOS):
        mais_um(i, 0 if i < X.MAX_PEDIDOS // 2 else 1000)
    del perguntas[:]
    for i in range(100):
        mais_um(X.MAX_PEDIDOS + i, 1000)
    assert len(perguntas) <= 1000
    guardadas = {"execucoes": fila._feitas_por, "leituras": fila._leituras, "pedidos": fila._por_dono}[especie]
    assert len(guardadas) == X.MAX_PEDIDOS and guardadas.quantas(0) == X.MAX_PEDIDOS // 2
    fila.recusados(10 ** 15)
    assert not guardadas and not fila._sem_leitura and not fila._pedidos and not fila._feitas


def test_a_conta_e_a_de_quando_entrou():
    """The ranges of /etc/subuid are read again at each capture: the entry leaves the account it came in."""
    de = {100000: 1000}
    fila = X.Fila(lambda uid: de.get(uid, uid))
    fila.poe("a", 100000, "A")
    de.clear()
    assert fila.quantas(1000) == 1 and fila["a"] == "A" and fila.tira("a") == "A" and not fila and not fila._por_conta


@pytest.mark.parametrize("pedido, espera", [
    (_p(1000, "/r", pid=5, uid=0), True), (_p(1000, "/r", pid=5, uid=1000), True), (_p(1000, "/r", pid=200, uid=1000), False)])
def test_a_duvida_e_do_processo_que_ficou_sem_pedido(pedido, espera):
    """FAILS on cf301de: 33 executions in a row of any user hid the refused requests of the whole host. [F-897]"""
    fila = X.Execucoes()
    for i in range(33):
        fila.executou(200, 1001 + i, "/x", lambda _p: None, uid=1000)
    fila.pedido(pedido)
    assert bool(fila.recusados(10 ** 12)) is espera and fila.sem_resposta == (0 if espera else 1)


@pytest.mark.parametrize("dita, de_root, de_ana, de_bia", [
    ({}, False, False, False), ({"comuns": True}, True, False, False), ({"uid": 0}, False, True, True),
    ({"uid": 1000}, True, False, True), ({"uid": 1000, "comuns": True}, True, False, True)])
def test_alcance_da_duvida(dita, de_root, de_ana, de_bia):
    fila = X.Execucoes()
    for uid in (0, 1000, 1001):
        fila.pedido(_p(5, "/nao", pid=100 + uid, uid=uid))
    fila.duvida(9, **dita)
    vistos = [p.uid for p in fila.recusados(10 ** 12)]
    assert [uid in vistos for uid in (0, 1000, 1001)] == [de_root, de_ana, de_bia]


def test_as_duvidas_tem_teto_e_prazo():
    """Above the ceiling, the doubt of the oldest process becomes the one of its user, and never of root."""
    fila = X.Execucoes(maximo=8)
    for pid in range(20):
        for i in range(X.MAX_POR_PROCESSO + 1):
            fila.executou(pid, 10 * pid + i, "/x", lambda _p: None, uid=1000)
    assert len(fila._duvida_do_processo) == 8 and list(fila._duvida_da_conta) == [1000]
    fila.pedido(_p(1, "/nao", pid=0, uid=1000))
    fila.pedido(_p(1, "/nao", pid=900, uid=0))
    assert [p.pid for p in fila.recusados(12 * SEGUNDO)] == [900]
    fila.recusados(10 ** 12)
    assert not fila._duvida_do_processo and not fila._duvida_da_conta


def _enche(fila, pids, quando, uid):
    for pid in pids:
        for i in range(X.MAX_POR_PROCESSO + 1):
            fila.executou(pid, quando + i, "/x", lambda _p: None, uid=uid)


def test_a_duvida_nunca_recua():
    """FAILS on 818f5dc: an older loss of the same user put the doubt back, and an execution became an attempt. [F-905]"""
    fila = X.Execucoes(maximo=4)
    fila.duvida(5000, uid=1000, comuns=True)
    fila.pedido(_p(4500, "/nao", pid=777, uid=1000))
    _enche(fila, range(5), 1000, 1000)
    fila.duvida(10, uid=1000)
    assert fila._duvida_da_conta == {1000: 5000}
    fila.duvida(9, comuns=True)
    fila.duvida(9)
    fila.duvida(8, comuns=True)
    fila.duvida(8)
    assert fila._duvida_dos_comuns == fila._duvida_geral == 9
    assert not fila.recusados(12 * SEGUNDO) and fila.sem_resposta == 1


@pytest.mark.parametrize("quem_sai, quem_entra", [(1000, 0), (0, 1000)])
def test_o_processo_que_sai_deixa_a_duvida_na_propria_conta(quem_sai, quem_entra):
    """FAILS on 818f5dc: the account marked was the one of the process that came in. [F-906]"""
    fila = X.Execucoes(maximo=4)
    _enche(fila, range(1, 5), 1000, quem_sai)
    _enche(fila, [888], 5001, quem_entra)
    assert list(fila._duvida_da_conta) == [quem_sai]
    fila.pedido(_p(999, "/nao", pid=999, uid=quem_entra))
    fila.pedido(_p(999, "/nao", pid=998, uid=quem_sai))
    assert [p.pid for p in fila.recusados(12 * SEGUNDO)] == [999] and fila.sem_resposta == 1


def test_recusa_nao_vai_para_outro_processo_com_o_mesmo_numero():
    """FAILS on cf301de: the attempt was listed in the process that had the number later. [F-899]"""
    E = pytest.importorskip("src.core.engine")
    P = pytest.importorskip("src.collectors.process_tree")
    from src.core import vigilancia as V
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    m._execucoes, m.em_janela, m.vigilancia, m.tree = X.Execucoes(), True, V.Vigilancia(), P.ProcessTree()
    m._agora_ns = lambda: 10 ** 12
    pid = 2 ** 22 + 7
    m.tree.nodes[pid] = P.ProcessNode(pid, 1, "outro", 1000, 120)
    m.tree.nodes[pid].start_ticks = 500
    for ticks in (400, 500):
        m._execucoes.pedido(_p(1, "/nao/%d" % ticks, pid=pid)._replace(inicio=ticks * 10000000))
    m._recolher_recusadas()
    assert m.tree.nodes[pid].refused_execs == ["/nao/500"]
    assert m.vigilancia.recolher(V.MODO_HIBRIDO)["execucoes_recusadas"] == 1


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


RAJADA = r'''
import os, sys, time
fim = time.time() + 5
filhos = []
for _ in range(4):
    pid = os.fork()
    if not pid:
        os.setgid(4242); os.setuid(4242)
        while time.time() < fim:
            f = os.fork()
            if not f:
                os.execl("/bin/sh", "sh", sys.argv[1] + "/elo", "40")
            os.waitpid(f, 0)
        os._exit(0)
    filhos.append(pid)
time.sleep(1.5)
for i in range(20):
    f = os.fork()
    if not f:
        try:
            os.execv(sys.argv[1] + "/recusado-%d." % i, ["x"])
        except OSError:
            os._exit(0)
    os.waitpid(f, 0)
    time.sleep(0.1)
for f in filhos:
    os.waitpid(f, 0)
'''


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="loading probes needs root")
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_rajada_de_um_usuario_nao_esconde_a_recusa_de_root(nome):
    """FAILS on cf301de, and before it: none of the attempts of root was listed during the burst. [F-897]"""
    E = pytest.importorskip("src.core.engine")
    pasta = tempfile.mkdtemp(prefix="si-rajada-", dir="/var/tmp")
    os.chmod(pasta, 0o755)
    with open(pasta + "/elo", "w") as arq:
        arq.write('[ "$1" = 0 ] || exec /bin/sh "$0" $(($1 - 1))\n')
    for i in range(20):
        open(pasta + "/recusado-%d." % i, "w").close()          # without the permission to execute
    m = E.SysInspectorEngine({"general": {}, "daemon": {"probe_engine": nome}})
    try:
        m.start()
        if (m.motor_info or {}).get("motor") != nome:
            pytest.skip("engine %s does not load on this host" % nome)
        time.sleep(1)
        subprocess.check_call([sys.executable, "-I", "-c", RAJADA, pasta])
        time.sleep(X.ESPERA_NS / 1e9 + 1.5)
    finally:
        m.stop()
        m.cleanup()
        shutil.rmtree(pasta)
    listadas = [r for no in m.tree.nodes.values() for r in no.refused_execs if "/recusado-" in r]
    perdidos = m.__dict__.get("_perdidos_por_canal", {})
    assert len(listadas) == 20 or perdidos.get("events_de_root") or perdidos.get("args_de_root"), (listadas, perdidos)

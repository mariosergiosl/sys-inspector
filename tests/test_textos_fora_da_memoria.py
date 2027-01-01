# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_textos_fora_da_memoria.py
# DESCRIPTION: F-889, F-890. A probe cannot wait for a page: the text of a call in one that is not in
#              memory was recorded as an empty text, with no notice, and with it went the finding.
#              Here every text is in a page of a file that nobody has touched.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import os
import platform
import shutil
import subprocess
import sys
import threading
import time
import types

import pytest

from src.core import vigilancia as V
from tests.test_programas_de_32_bits import _motor

SEM_ROOT = not hasattr(os, "geteuid") or os.geteuid() != 0
COMUM = r'''
import ctypes, mmap, os, socket, struct, sys, time
L = ctypes.CDLL(None, use_errno=True)
L.mmap.restype = ctypes.c_void_p
L.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t] + [ctypes.c_int] * 3 + [ctypes.c_long]
P = sys.argv[1]
def frio(s):
    """Address of bytes in a page that is in no memory of this process."""
    s = s.encode() if isinstance(s, str) else s
    n = P + "/frio-%d" % (time.monotonic() * 1e9)
    with open(n, "wb") as a:
        a.write(b"\0" * 4096 + s + b"\0" * 4096)
    f = os.open(n, 0)
    os.unlink(n)
    p = L.mmap(None, 8192, 3, 2, f, 0) + 4096
    os.close(f)
    return ctypes.c_void_p(p)
def vetor(*itens):
    v = (ctypes.c_void_p * (len(itens) + 1))()
    for i, x in enumerate(itens):
        v[i] = x if isinstance(x, int) else x.value
    return v
def filho(f):
    pid = os.fork()
    if not pid:
        try:
            f()
        finally:
            os._exit(1)
    os.waitpid(pid, 0)
'''
EXECUCOES = COMUM + r'''
PROG = P + "/mostra"
filho(lambda: L.execv(PROG.encode(), vetor(*[frio(x) for x in ("a0", "simples-1", "/tmp/si-frio.sh")])))
# argv[0] is of the program: a long one does not push the others out, and an empty one hides nothing.
filho(lambda: L.execv(PROG.encode(), vetor(frio("z" * 9000), frio("nome-longo"))))
filho(lambda: L.execv(PROG.encode(), vetor(*[frio("n%d" % i) for i in range(12)])))
SCRIPT = P + "/roteiro.sh"
filho(lambda: L.execv(SCRIPT.encode(), vetor(frio("a0"), frio("do-script"), frio(SCRIPT), frio("depois-do-caminho"))))
filho(lambda: L.syscall(322, os.open(PROG, os.O_RDONLY), b"", vetor(frio("a0"), frio("por-descritor")),
                        vetor(), 0x1000) if os.uname().machine == "x86_64" else None)
filho(lambda: L.execv(frio(P + "/nao-existe"), vetor(frio("a0"), frio("recusado"))))
filho(lambda: L.execv(PROG.encode(), vetor(frio("a0"))))
'''
CHAMADAS = COMUM + r'''
ALVO = P + "/alvo"
def alvo(nome):
    open(P + "/" + nome, "w").close()
    return frio(P + "/" + nome)
L.open(alvo("aberto"), 0)
L.chmod(alvo("com-bit"), 0o4755)
L.utimes(alvo("com-data"), None)
L.truncate(alvo("cortado"), ctypes.c_long(3))
L.mknod(frio(P + "/fila"), 0o10600, ctypes.c_ulong(0))
L.memfd_create(frio("so-na-memoria"), 0)
L.mount(b"nada", frio(P + "/ponto-de-montagem"), b"tmpfs", ctypes.c_ulong(0x1000), None)
s = socket.socket()
L.bind(s.fileno(), frio(struct.pack("<H", 2) + struct.pack(">H", 34567) + bytes([127, 0, 0, 1]) + bytes(8)), 16)
# Refused before the kernel copies the text: said to be not read, and the text of the next call, which
# is not observed, is not taken for it.
L.truncate(frio(P + "/recusado"), ctypes.c_long(-1))
os.stat(P + "/com-bit")
if os.uname().machine == "x86_64":
    def clona(flags):
        pid = L.syscall(435, frio(struct.pack("<8Q", flags, 0, 0, 0, 17, 0, 0, 0)), 64)
        if pid == 0:
            os._exit(0)
        if pid > 0:
            os.waitpid(pid, 0)
    clona(0x04000000)
    clona(0)
'''


@pytest.fixture
def pasta():
    caminho = "/var/tmp/si-frio-%d" % os.getpid()       # a file system with pages of files
    os.mkdir(caminho)
    with open("/bin/true", "rb") as origem, open(caminho + "/mostra", "wb") as destino:
        destino.write(origem.read())
    with open(caminho + "/roteiro.sh", "w") as arq:
        arq.write("#!/bin/sh -e\n:\n")
    os.chmod(caminho + "/mostra", 0o755)
    os.chmod(caminho + "/roteiro.sh", 0o755)
    yield caminho
    shutil.rmtree(caminho)


def _observa(nome, comando, monkeypatch, em_janela=True, espera=None):
    """(engine, PID) after the command ran with the probes of the engine `nome` loaded."""
    E = pytest.importorskip("src.core.engine")
    P = pytest.importorskip("src.collectors.process_tree")
    from src.core import execucoes as X
    monkeypatch.setattr(P.ProcessNode, "update_static_info", lambda self: None)
    b = _motor(nome)
    b.carregar()
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    m.lock, m.tree, m.em_janela, m.secundario = threading.RLock(), P.ProcessTree(), em_janela, None
    m.modo, m.vigilancia, m.eventos_perdidos = V.MODO_HIBRIDO, V.Vigilancia(), 0
    m._execucoes, m.backend, m.config, m.ao_gatilho = X.Execucoes(), b, {}, None
    try:
        b.definir_filtro(os.getpid())
        b.abrir_canais({"events": m._handle_bpf_event, "args_events": m._handle_args_event}, lambda *_a: None)
        b.ajustar(1, 1 if em_janela else 0)
        b.ajustar(0, 2 if em_janela else 1)
        p = subprocess.Popen(comando, stderr=subprocess.PIPE)
        while p.poll() is None:
            b.sondar(20)
        erro = p.stderr.read()
        p.stderr.close()
        assert p.returncode == 0, erro
        limite = time.time() + 20
        while not os.path.exists(espera or "/") and time.time() < limite:
            b.sondar(20)
        fim = time.time() + 1.5
        while time.time() < fim:
            b.sondar(50)
        monkeypatch.setattr(X, "ESPERA_NS", 0)
        if hasattr(m, "_soltar_ilegiveis"):
            m._soltar_ilegiveis(tudo=True)
        m._recolher_recusadas()
    finally:
        b.descarregar()
    return m, p.pid


@pytest.mark.skipif(SEM_ROOT, reason="loading probes needs root")
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_argumentos_de_um_programa_executado(nome, pasta, monkeypatch):
    """FAILS on 3e19c0e: every line of arguments below was empty."""
    m, pai = _observa(nome, [sys.executable, "-I", "-c", EXECUCOES, pasta], monkeypatch)
    nos = [n for n in m.tree.nodes.values() if n.ppid == pai]
    linhas = [n.exec_args for n in nos if n.cmd.startswith(pasta + "/mostra")]
    assert sorted(linhas) == sorted([
        "simples-1 /tmp/si-frio.sh", "nome-longo", "n1 n2 n3 n4 n5 n6 n7 n8 ...", ""]), linhas
    assert [n.cmd for n in nos if n.cmd.startswith(pasta + "/roteiro")] == [
        "%s/roteiro.sh do-script %s/roteiro.sh depois-do-caminho" % (pasta, pasta)]
    if platform.machine() == "x86_64":
        assert [n.exec_args for n in nos if n.cmd.startswith("/dev/fd/")] == ["por-descritor"]
    assert not [n for n in nos if n.args_unread]
    # The finding that depends on the argument.
    assert [n for n in nos if "simples-1" in n.exec_args][0].anomaly_score > 0
    # The refused one has no memory of its own to read: what was not read is said.
    assert [n.refused_execs for n in nos if n.refused_execs] == [["(caminho ilegivel) [?]"]]
    assert m._execucoes.sem_pedido == 0


@pytest.mark.skipif(SEM_ROOT or platform.machine() != "x86_64", reason="loading probes needs root on x86_64")
@pytest.mark.parametrize("vetor, linha", [("prog, a1, a2, 0", " do-32 /tmp/b.sh"), ("0", "")])
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_argumentos_de_um_programa_de_32_bits(nome, vetor, linha, pasta, monkeypatch):
    """[F-900] The second case has no argument at all, which the kernels before 5.18 accept: nothing is unread."""
    from src.probes import backend
    if not shutil.which("as") or not shutil.which("ld") or not backend.entradas_de_32_bits():
        pytest.skip("no 32-bit program can be made or run here")
    base = pasta + "/x32"
    with open(base + ".s", "w") as arq:         # nothing touches the page of the texts, nor the one of argv
        arq.write('.globl _start\n.data\nprog: .asciz "%s"\na1: .asciz "do-32"\na2: .asciz "/tmp/b.sh"\n'
                  ".balign 4096\nargv: .long %s\n.text\n_start:\n"
                  "mov $11, %%eax\nmov $prog, %%ebx\nmov $argv, %%ecx\nxor %%edx, %%edx\nint $0x80\n"
                  "mov $1, %%eax\nmov $1, %%ebx\nint $0x80\n" % (base.replace("x32", "y32"), vetor))
    with open(pasta + "/y32.s", "w") as arq:
        arq.write(".globl _start\n.text\n_start:\nmov $1, %eax\nxor %ebx, %ebx\nint $0x80\n")
    for qual in ("x32", "y32"):
        subprocess.check_call(["as", "--32", "-o", pasta + "/o", "%s/%s.s" % (pasta, qual)])
        subprocess.check_call(["ld", "-m", "elf_i386", "-o", "%s/%s" % (pasta, qual), pasta + "/o"])
    try:
        subprocess.call([base])
    except OSError as exc:
        pytest.skip("this kernel refuses 32-bit programs: %s" % exc)
    m, pid = _observa(nome, [base], monkeypatch)
    assert m.tree.nodes[pid].cmd == pasta + "/y32" + linha and not m.tree.nodes[pid].args_unread


@pytest.mark.skipif(SEM_ROOT, reason="loading probes needs root")
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_texto_das_outras_chamadas(nome, pasta, monkeypatch):
    """FAILS on 3e19c0e: the names below were empty, and the clone3 was not recorded."""
    m, pid = _observa(nome, [sys.executable, "-I", "-c", CHAMADAS, pasta], monkeypatch)
    no = m.tree.nodes[pid]
    assert no.setid_changes == [pasta + "/com-bit (modo 4755)"]
    assert no.time_changes == [pasta + "/com-data"]
    assert sorted(no.truncations) == ["(caminho ilegivel) (cortado para -1 bytes)",
                                      pasta + "/cortado (cortado para 3 bytes)"], no.truncations
    assert no.special_files == [pasta + "/fila (fifo)"]
    assert no.memfd_names == ["so-na-memoria"] and no.memfd_created == 1
    assert no.mount_ops == [pasta + "/ponto-de-montagem (flags 0x1000)"]
    assert no.listening == ["IPv4 127.0.0.1:34567"]
    assert pasta + "/aberto" in no.open_files and "(caminho ilegivel)" not in no.open_files
    if platform.machine() == "x86_64":
        assert no.ns_children == ["processo filho em namespace novo: uts"] and no.ns_changes == 0


@pytest.mark.skipif(SEM_ROOT, reason="loading probes needs root")
@pytest.mark.parametrize("nome", ["core", "bcc"])
def test_fora_da_janela_o_registro_tem_o_texto(nome, pasta, monkeypatch):
    # setsid -f: init adopts the program, because the descendants of the agent are not recorded.
    texto = EXECUCOES + CHAMADAS[len(COMUM):] + "\nopen(P + '/fim', 'w').close()\n"
    m, _pid = _observa(nome, ["setsid", "-f", sys.executable, "-I", "-c", texto, pasta], monkeypatch,
                       em_janela=False, espera=pasta + "/fim")
    registros = collections.defaultdict(list)
    for r in m.recolher_vigilancia()["registros"]:
        if pasta in r["arquivo"] or r["arquivo"].startswith(("(", "so-na")) or "34567" in r["arquivo"]:
            registros[r["tipo"]].append((r["arquivo"].replace(pasta, ""), r.get("args")))
    assert ("/mostra", "simples-1 /tmp/si-frio.sh") in registros["E"], dict(registros)
    assert registros["F"] == [("/com-bit (modo 4755)", None)] and registros["G"] == [("so-na-memoria", None)]
    assert sorted(registros["J"]) == [("(caminho ilegivel) (cortado para -1 bytes)", None),
                                      ("/cortado (cortado para 3 bytes)", None)]
    assert registros["L"] == [("IPv4 127.0.0.1:34567", None)]


# ------------------------------------------------------------------------------
# Without probes
# ------------------------------------------------------------------------------
def _ev(classe, marcas=0, pid=7, prio=0, valor=0, nome="", uid=0):
    return types.SimpleNamespace(type_id=classe.encode(), marcas=marcas, pid=pid, prio=prio, valor=valor, nome=nome,
                                 uid=uid)


def test_a_chamada_e_registrada_uma_vez():
    from src.core import textos_ilegiveis as T
    agora = [100.0]
    fila = T.Ilegiveis(relogio=lambda: agora[0])
    comum = _ev("F")
    assert fila.chega(comum) == [comum]
    copia = _ev("F", T.M_COPIADO, valor=1, nome="/a")
    assert fila.chega(_ev("F", T.M_NAO_LIDO, valor=1)) == [] and fila.chega(copia) == [copia]
    # In BCC there is one channel for each CPU: the copy may be read first.
    assert fila.chega(copia) == [copia] and fila.chega(_ev("F", T.M_NAO_LIDO, valor=1)) == []
    agora[0] += 5
    assert fila.soltar() == [] and not fila._esperando and not fila._adiantados
    # The copy of another process, or of another call, is not of this one.
    sozinho = _ev("F", T.M_NAO_LIDO, valor=1)
    fila.chega(sozinho)
    assert fila.chega(_ev("F", T.M_COPIADO, pid=8, valor=1)) and fila.chega(_ev("F", T.M_COPIADO, valor=2))
    assert fila.soltar() == []
    agora[0] += T.ESPERA_S + 1
    assert [e.valor for e in fila.soltar()] == [1]
    # A clone3 whose flags ask for no namespace is not an event.
    fila.chega(_ev("C", T.M_NAO_LIDO))
    assert fila.chega(_ev("C", T.M_COPIADO)) == [] and fila.soltar(tudo=True) == []


def test_a_espera_tem_teto_e_nada_se_perde(monkeypatch):
    from src.core import textos_ilegiveis as T
    monkeypatch.setattr(T, "MAX_ESPERANDO", 3)
    fila = T.Ilegiveis(relogio=lambda: 1.0)
    saida = [e for i in range(5) for e in fila.chega(_ev("O", T.M_NAO_LIDO, pid=i))] + fila.soltar(tudo=True)
    assert [e.pid for e in saida] == [0, 1, 2, 3, 4]


def test_a_espera_de_um_usuario_nao_tira_a_de_outro():
    """FAILS on cf301de: 4,096 calls of a common user took out the one of root, recorded twice when its text came."""
    from src.core import textos_ilegiveis as T
    fila = T.Ilegiveis(relogio=lambda: 1.0, dono=lambda uid: 1000 if uid >= 100000 else uid)
    assert fila.chega(_ev("G", T.M_NAO_LIDO, pid=42)) == [] == fila.chega(_ev("G", T.M_NAO_LIDO, pid=43, uid=1001))
    for i in range(5000):
        fila.chega(_ev("O", T.M_NAO_LIDO, pid=100 + i, uid=1000 if i % 2 else 100000 + i))
        fila.chega(_ev("O", T.M_COPIADO, pid=9000 + i, uid=1000))
    assert len(fila._esperando) == T.MAX_ESPERANDO // 4 + 2 and len(fila._adiantados) == T.MAX_ESPERANDO // 4
    for pid, uid in ((42, 0), (43, 1001)):
        copia = _ev("G", T.M_COPIADO, pid=pid, uid=uid)
        assert fila.chega(copia) == [copia]
    assert not {42, 43} & set(e.pid for e in fila.soltar(tudo=True)) and not fila._da_chave
    # Many users together have the room, and root keeps its own.
    fila.chega(_ev("G", T.M_NAO_LIDO, pid=42))
    for i in range(8 * T.MAX_ESPERANDO // 4):
        fila.chega(_ev("O", T.M_NAO_LIDO, pid=100 + i, uid=2000 + i % 8))
    assert len(fila._esperando) == T.MAX_ESPERANDO + 1 and fila.soltar(tudo=True)[0].pid == 42


def test_a_fila_dos_textos_e_feita_uma_vez():
    """FAILS on cf301de: one was made, and thrown away, at each event of the probes."""
    E = pytest.importorskip("src.core.engine")
    motor = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    feitas, verdadeira = [], E.Ilegiveis
    try:
        E.Ilegiveis = lambda *a, **k: feitas.append(1) or verdadeira(*a, **k)
        assert motor._textos_ilegiveis() is motor._textos_ilegiveis() and len(feitas) == 1
    finally:
        E.Ilegiveis = verdadeira


def _fendas(*textos):
    return [t.encode().ljust(48, b"\0") for t in textos] + [b"\0" * 48] * (8 - len(textos))


@pytest.mark.parametrize("via, textos, falhas, certo", [
    (2, ("-l", "/tmp"), 0, ("-l /tmp", True)), (2, ("-l", ""), 2, ("-l [?]", False)),
    (2, (), 0x200, ("[?] ...", False)),
    (3, ("-e", "/p/x.sh", "um", "/p/x.sh"), 0, ("um /p/x.sh", True)),
    (2, tuple("12345678"), 0x200, ("1 2 3 4 5 6 7 8 [?] ...", False)),     # the ninth pointer was not read (F-900)
    (3, ("/p/x.sh", "um", ""), 4, ("um [?]", False)), (3, ("", "/p/x.sh", "um"), 1, ("um", True)),
    # The path is not among them: nothing is left out by guess. Nor is what is not said to be a script.
    (3, ("-e", "um"), 0, ("-e um", True)), (4, ("-e", "/p/x.sh"), 0, ("-e /p/x.sh", True)),
    (2, ("-c", "/p/x.sh"), 0, ("-c /p/x.sh", True))])
def test_argumentos_lidos_da_memoria_do_programa(via, textos, falhas, certo):
    from src.core import eventfmt
    assert eventfmt.argumentos_executados(_fendas(*textos), 0, falhas, via, "/p/x.sh") == certo


def test_os_argumentos_do_kernel_valem_mais_em_qualquer_ordem():
    from src.core import engine as E, execucoes as X
    pedido = X.Pedido(7, 0, 1, "/p/x", "falso", False, 0)
    ruim = pedido._replace(args="[?]", falhas=1)

    def leitura(via=2, falhas=0):
        return X.Leitura(7, 0, 2, _fendas("certo"), 0, falhas, via)
    for ordem, certo in (((pedido, leitura()), ("certo", True)), ((leitura(), pedido), ("certo", True)),
                         ((ruim, leitura(falhas=1)), ("[?]", False)), ((ruim, leitura()), ("certo", True)),
                         ((leitura(falhas=1), pedido), ("falso", True)), ((leitura(via=4), pedido), ("falso", True)),
                         ((leitura(via=4), ruim), ("certo", True))):
        fim = []
        do_pedido, da_leitura = E._escolhe_os_argumentos("/p/x", lambda *r: fim.append(r))
        for item in ordem:
            (do_pedido if isinstance(item, X.Pedido) else da_leitura)(item)
        assert fim[-1] == certo, ordem


def test_duas_execucoes_lidas_antes_dos_pedidos():
    """FAILS on 3e19c0e: of a script and its interpreter (env), the first request was an attempt refused."""
    from src.core import execucoes as X
    fila, vistos = X.Execucoes(), []
    for quando, arquivo in ((2, "/usr/bin/env"), (4, "/usr/bin/python3")):
        fila.executou(7, quando, arquivo, lambda p: vistos.append(p.arquivo))
    for quando, arquivo in ((1, "/usr/bin/env"), (3, "/usr/bin/python3")):
        fila.pedido(X.Pedido(pid=7, uid=0, quando=quando, arquivo=arquivo, args="", via_descritor=False, descritor=0))
    assert vistos == ["/usr/bin/env", "/usr/bin/python3"]
    assert fila.recusados(10 ** 12) == [] and fila.sem_pedido == 0


@pytest.mark.parametrize("pedido, leitura, certo", [(0, 0, 1), (1, 0, 0), (0, 1, 0), (1, 1, 0)])
def test_sem_argumentos_so_quando_nenhuma_das_fontes_chegou(pedido, leitura, certo):
    from src.core import execucoes as X
    fila, lidos = X.Execucoes(), []
    dela = X.Leitura(7, 0, 2, [], 0, 0, 2)
    if leitura:
        fila.leitura(dela)
    fila.executou(7, 2, "/p/x", lambda p: None, ao_ler=lidos.append)
    if pedido:
        fila.pedido(X.Pedido(pid=7, uid=0, quando=1, arquivo="/p/x", args="", via_descritor=False, descritor=0))
    fila.recusados(10 ** 12)
    assert fila.sem_pedido == certo and lidos == [dela] * leitura
    assert not fila._sem_leitura and not fila._leituras and not fila._feitas and not fila._feitas_por


def test_as_leituras_tem_teto_por_usuario():
    from src.core import execucoes as X
    fila = X.Execucoes(maximo=10)
    fila.leitura(X.Leitura(1, 1001, 1, [], 0, 0, 2))
    for i in range(50):
        fila.leitura(X.Leitura(100 + i, 1000, 1, [], 0, 0, 2))
    assert len(fila._leituras) == 10 and (1, 1) in fila._leituras


@pytest.mark.parametrize("classe, alvo, em_ingles", [
    ("O", "(caminho ilegivel)", "(path not readable)"), ("J", "(caminho ilegivel) (zerado)", "(path not readable) (emptied)"),
    ("G", "(nome ilegivel)", "(name not readable)"), ("L", "(endereco ilegivel)", "(address not readable)"),
    ("M", "(parametros ilegiveis)", "(parameters not readable)"),
    ("K", "(linha de comando ilegivel)", "(command line not readable)"),
    ("C", "processo filho com opcoes ilegiveis", "child process with unreadable options"),
    ("pedido", "(caminho ilegivel) [?]", "(path not readable) [?]"),
    ("G", "(caminho ilegivel)", "(caminho ilegivel)")])        # a name chosen by the host
def test_o_que_nao_foi_lido_sai_no_idioma(classe, alvo, em_ingles):
    from src.core.textos_do_agente import alvo_da_sonda
    assert alvo_da_sonda(classe, alvo, "en") == em_ingles


def test_o_relatorio_diz_que_ha_argumento_nao_lido():
    from src.exporters import html_report as H
    no = types.SimpleNamespace(cmd="/p/x [?]", cmd_cut={}, cut_counts={}, args_unread=True)
    assert "[?]" in H._cortes_do_processo(no)
    no.args_unread = False
    assert H._cortes_do_processo(no) == ""


def test_trecho_tls_fora_da_memoria_e_contado():
    from src.core.nome_tls import NomesTls
    nomes = NomesTls()
    nomes.sem_memoria(5, 1000)
    assert nomes.deixados == {1000: 1}

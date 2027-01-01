# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_mapas_por_processo.py
# DESCRIPTION: The kernel maps with one entry per process (F-698, F-703, F-704,
#              F-705, F-707): no user takes the place of root, what has no place is
#              counted, and a PID used again is not joined to the process before it.
# AUTHOR: Mario Luz
# ==============================================================================
"""Maps with one entry per process: places by user, start of the process, losses counted."""
import ctypes
import os
import struct
import subprocess
import sys
import threading
import time

import pytest

from src.core import engine as E
from src.collectors.process_tree import ProcessTree
from src.core.nome_tls import NomesTls
from src.core.vigilancia import Vigilancia
from src.probes.backend import MAPAS_EM_ANDAMENTO, Recusas, COMUNS, separa_chave, mostrar_raiz
from src.probes.backend_core import LugarT

COMUM = 3000000007          # outside the ranges of /etc/subuid
POR_USUARIO = 32768 // 4    # SI_POR_USUARIO
MOTORES = ["core", "bcc"]
REDES = ("net_bytes_sent", "net_bytes_recv", "tcp_retrans_map", "tcp_drop_map")


def _motor(nome):
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        pytest.skip("exige root num Linux")
    if nome == "bcc":
        pytest.importorskip("bcc")
        from src.probes.backend import BackendBcc
        return BackendBcc(log=lambda _m: None)
    from src.probes import backend_core
    try:
        return backend_core.BackendCore(log=lambda _m: None)
    except Exception as exc:
        pytest.skip("motor CO-RE indisponivel aqui: %s" % exc)


def _inicio(pid):
    with open("/proc/%d/stat" % pid) as fh:
        return int(fh.read().rsplit(")", 1)[1].split()[19])


# The process of the test is the agent for the BCC engine: another one makes the calls.
CONSULTA = """
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"\\1\\2\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0\\7example\\4test\\0\\0\\1\\0\\1", ("127.0.0.1", 53))
print("ok", flush=True)
sys.stdin.read()
"""
DESCARTE_E_CHMOD = """
import os, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(5):
    try:
        s.sendto(b"x" * 20, ("127.0.0.1", 9))
    except OSError:
        pass
pasta = os.open(sys.argv[1], os.O_RDONLY)
os.dup2(pasta, 77)
os.chmod("alvo", 0o4700, dir_fd=77)
"""
ASSINCRONA = """
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
ctx = ctypes.c_ulong(0)
assert not libc.syscall(206, 8, ctypes.byref(ctx))
dados = ctypes.create_string_buffer(4096)
fh = open(sys.executable, "rb")
iocb = (ctypes.c_uint8 * 64)()
ctypes.c_uint32.from_buffer(iocb, 20).value = fh.fileno()
ctypes.c_uint64.from_buffer(iocb, 24).value = ctypes.addressof(dados)
ctypes.c_uint64.from_buffer(iocb, 32).value = 4096
lista = (ctypes.c_void_p * 1)(ctypes.addressof(iocb))
fim = (ctypes.c_uint8 * 32)()
import os
os.setuid(%d)
for _ in range(50):
    assert libc.syscall(209, ctx, 1, lista) == 1
    assert libc.syscall(208, ctx, 1, 1, fim, None) == 1
""" % COMUM


def _espera(b, chegou, segundos=15):
    fim = time.time() + segundos
    while not chegou() and time.time() < fim:
        b.sondar(100)


@pytest.fixture(scope="module", params=MOTORES)
def sondas(request):
    """The engine loaded once for all the cases, each one with the maps and the lists empty."""
    b = _motor(request.param)
    b.recebidos, b.consultas, b.trechos = [], [], []
    try:
        b.carregar()
        b.definir_filtro(2 ** 31 - 1)
        b.abrir_canais({"events": b.recebidos.append, "dns_events": b.consultas.append,
                        "tls_events": b.trechos.append}, lambda *_a: None)
        yield b
    finally:
        b.descarregar()


@pytest.fixture
def b(sondas):
    sondas.ajustar(1, 1)
    sondas.ajustar(0, 2)
    sondas.zerar("io_soma", *(REDES + MAPAS_EM_ANDAMENTO))
    del sondas.recebidos[:], sondas.consultas[:], sondas.trechos[:]
    yield sondas
    sondas.ajustar(0, 0)
    sondas.sondar(200)


def test_processos_de_um_usuario_nao_tiram_o_lugar_de_root(b):
    """FAILS on 6a05f87: 10,240 processes filled the map, and root was not measured from then on."""
    muitos = ("import os\nos.setgid(65534)\nos.setuid(%d)\n"
              "for _ in range(%d):\n"
              "    p = os.fork()\n"
              "    if not p:\n"
              "        os.read(os.open('/proc/self/comm', os.O_RDONLY), 9)\n"
              "        os._exit(0)\n"
              "    os.waitpid(p, 0)\n") % (COMUM, 10300)
    subprocess.check_call([sys.executable, "-c", muitos])
    dd = subprocess.Popen(["dd", "if=/dev/zero", "of=/dev/null", "bs=1000", "count=500"],
                          stderr=subprocess.DEVNULL)
    dd.wait()
    somas = list(b.somas_de_io())
    assert [s[1] >= 500000 for s in somas if s[0] == dd.pid] == [True], len(somas)
    recusas = b.medidas_perdidas()
    assert recusas.get("UID %d" % COMUM, 0) >= 10300 - POR_USUARIO - 200, recusas
    # Emptying the maps gives the places back, and what was refused stays counted.
    b.zerar("io_soma", *MAPAS_EM_ANDAMENTO)
    assert b.medidas_perdidas()["UID %d" % COMUM] >= recusas["UID %d" % COMUM]
    ler = "import os; os.setuid(%d); os.read(os.open('/dev/zero', 0), 777777)" % COMUM
    p = subprocess.Popen([sys.executable, "-c", ler])
    p.wait()
    assert [s[1] >= 777777 for s in b.somas_de_io() if s[0] == p.pid] == [True]


def test_inicio_do_processo_e_o_de_proc_stat(b):
    """The start that comes with each measure is field 22 of /proc/<pid>/stat."""
    p = subprocess.Popen(["cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        p.stdin.write(b"x" * 5000)
        p.stdin.flush()
        p.stdout.read(5000)
        quem = subprocess.Popen([sys.executable, "-c", CONSULTA], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        quem.stdout.readline()
        _espera(b, lambda: [e for e in b.consultas if e.pid == quem.pid])
        assert [x[5] for x in b.somas_de_io() if x[0] == p.pid] == [_inicio(p.pid) & 0xffffffff]
        meus = [e for e in b.consultas if e.pid == quem.pid]
        assert meus and int(meus[0].inicio) // 10000000 == _inicio(quem.pid) and meus[0].uid == 0
        quem.communicate()
    finally:
        p.stdin.close()
        p.wait()


def test_pacote_descartado_diz_a_versao_do_ip_e_chmod_a_pasta(b, tmp_path):
    """FAILS on 6a05f87 with BCC: ip_ver 0 in the packet, and 1 in the place of the folder of fchmodat."""
    alvo = tmp_path / "alvo"
    alvo.write_text("x")
    subprocess.check_call([sys.executable, "-c", DESCARTE_E_CHMOD, str(tmp_path)])

    def tipo(e):
        return chr(e.type_id[0]) if isinstance(e.type_id, bytes) else str(e.type_id)
    _espera(b, lambda: {"D", "F"} <= set(tipo(e) for e in b.recebidos))
    copias = [(tipo(e), e.ip_ver, e.prio) for e in b.recebidos]
    descartes = [c for c in copias if c[0] == "D"]
    assert descartes and all(c[1] == 4 for c in descartes), copias[:5]
    assert 77 in [c[2] for c in copias if c[0] == "F"], [c for c in copias if c[0] == "F"]


def test_conexao_aceita_depois_de_o_cliente_desistir_tem_a_porta(b):
    """FAILS on 6a05f87 (F-804): the port of the server came as 0."""
    codigo = ("import socket, struct, time\n"
              "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(5)\n"
              "print(s.getsockname()[1], flush=True)\n"
              "c = socket.socket(); c.setsockopt(1, 13, struct.pack('ii', 1, 0))\n"
              "c.connect(s.getsockname()); c.close(); time.sleep(0.3); s.accept()\n")
    p = subprocess.Popen([sys.executable, "-c", codigo], stdout=subprocess.PIPE)
    porta = int(p.communicate()[0])
    assert p.returncode == 0

    def minhas():
        return [e.sport for e in b.recebidos if e.pid == p.pid and e.type_id in (b"A", "A")]
    _espera(b, minhas)
    assert minhas() == [porta]


def test_operacao_assincrona_devolve_o_lugar(b):
    """A place is taken when the operation starts and given back when it ends."""
    p = subprocess.Popen([sys.executable, "-c", ASSINCRONA])
    assert p.wait() == 0
    soma, = [x for x in b.somas_de_io() if x[0] == p.pid]
    assert soma[1] >= 50 * 4096
    lugares = b.lugares_em_uso()
    assert lugares.get((5, COMUM)) == 0, lugares


def test_lugares_abaixo_de_zero_nao_param_a_medida(b):
    """FAILS on 3bd15f6: two CPUs giving back the last place left -1, read as four billion places in use."""
    for dono in (COMUM, COMUNS):
        chave = (5 << 32) | dono
        if b.nome == "bcc":
            tabela = b.bpf["si_lugares"]
            tabela[tabela.Key(chave)] = tabela.Leaf(0, -1, 0)
        else:
            k, v = ctypes.c_uint64(chave), LugarT(0, -1, 0)
            assert not b.lib.bpf_map_update_elem(b._fds["si_lugares"], ctypes.byref(k), ctypes.byref(v), 0)
    recusadas = b.medidas_perdidas().get("UID %d" % COMUM, 0)
    assert subprocess.call([sys.executable, "-c", ASSINCRONA]) == 0
    assert b.medidas_perdidas().get("UID %d" % COMUM, 0) == recusadas


def test_fora_da_janela_nada_e_somado(b):
    """Reads, writes and packets outside the window do not enter the sums of the next one."""
    b.ajustar(0, 1)
    b.ajustar(1, 0)
    p = subprocess.Popen([sys.executable, "-c", DESCARTE_E_CHMOD.split("pasta =")[0] + "open('/etc/hostname').read()"])
    assert p.wait() == 0
    # The other processes of the host may have entered before the window was closed.
    assert not [x for x in b.somas_de_io() if x[0] == p.pid]
    assert not [x for mapa in REDES for x in b.por_pid(mapa) if x[0] == p.pid]


def test_esvaziar_mapas_cheios_e_rapido(b):
    """The maps are emptied at the start of each window: with every entry in use it takes under 2 s."""
    for mapa in REDES:
        for i in range(1, 32001):
            if hasattr(b, "bpf"):
                b.bpf[mapa][ctypes.c_uint64(i)] = ctypes.c_uint64(i)
            else:
                k, v = ctypes.c_uint64(i), ctypes.c_uint64(i)
                b.lib.bpf_map_update_elem(b._fds[mapa], ctypes.byref(k), ctypes.byref(v), 0)
    assert len(list(b.por_pid(REDES[0]))) >= 32000
    t = time.time()
    b.zerar(*REDES)
    gasto = time.time() - t
    print("esvaziar 4 mapas de 32000: %.2f s" % gasto)
    # The packets of the host go on entering. The entries of the test have no start and go
    # from 1 to 32000; the idle task of the kernel, process 0, has no start either.
    assert not [x for x in b.por_pid(REDES[0]) if x[0] and not x[2]] and gasto < 2.0, gasto


def test_remocao_traz_o_caminho_inteiro(b, tmp_path):
    """FAILS on 6a05f87 (F-700): only the last folder, and a long name cut without a mark."""
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    pasta = str(tmp_path / "monte")
    os.mkdir(pasta)
    subprocess.check_call(["mount", "-t", "tmpfs", "tmpfs", pasta])
    try:
        raso, fundo = pasta + "/a/b", pasta + "/a/b/c/d/e/f"
        os.makedirs(fundo)
        nomes = [raso + "/" + "n" * 60, raso + "/" + "m" * 200, fundo + "/x", pasta + "/na-raiz"]
        for nome in nomes:
            open(nome, "w").close()
        p = subprocess.Popen(["rm"] + nomes)
        p.wait()

        def vistos():
            return [m._texto_do_evento(e, "U", "") for e in b.recebidos if e.pid == p.pid and e.type_id in (b"U", "U")]
        _espera(b, lambda: len(vistos()) >= 4)
        assert vistos() == [nomes[0], raso + "/" + "m" * 127 + "...", ".../c/d/e/f/x", nomes[3]]
    finally:
        subprocess.call(["umount", pasta])


def test_caminho_removido_com_a_raiz_do_host_num_snapshot(b, tmp_path):
    """FAILS on f0d8772: /etc/cron.d/x came as .../1/snapshot/etc/cron.d/x, and /etc/shadow was cut too."""
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    pasta = str(tmp_path / "monte")
    os.mkdir(pasta)
    subprocess.check_call(["mount", "-t", "tmpfs", "tmpfs", pasta])
    raiz = pasta + "/@/.snapshots/1/snapshot"
    # The same names in another place are not the root of the host.
    outra = pasta + "/@/home/u/.snapshots/1/snapshot"
    try:
        for base in (raiz, outra):
            os.makedirs(base + "/etc/cron.d")
        os.makedirs(raiz + "/usr/a/b/c/d")
        nomes = [raiz + "/etc/shadow", raiz + "/etc/cron.d/x", raiz + "/na-raiz", raiz + "/usr/a/b/c/d/x",
                 outra + "/etc/cron.d/x"]
        for nome in nomes:
            open(nome, "w").close()
        b.definir_filtro(os.getpid())
        mostrar_raiz(raiz)
        p = subprocess.Popen(["rm"] + nomes)
        p.wait()

        def vistos():
            return [m._texto_do_evento(e, "U", "") for e in b.recebidos if e.pid == p.pid and e.type_id in (b"U", "U")]
        _espera(b, lambda: len(vistos()) >= 5)
        assert vistos() == ["/etc/shadow", "/etc/cron.d/x", "/na-raiz", ".../a/b/c/d/x",
                            ".../1/snapshot/etc/cron.d/x"]
    finally:
        mostrar_raiz()
        b.definir_filtro(2 ** 31 - 1)
        subprocess.call(["umount", pasta])


PARTES_DE_UM_BYTE = """
import os, socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.44", 443))
s.listen(1)
os.setuid(%d)
c = socket.create_connection(("127.0.0.44", 443))
c.sendall(b"\\x16")
for _ in range(340):
    c.sendmsg([b"x"] * 6)
""" % COMUM


def test_cota_do_nome_tls_conta_cada_parte(b):
    """FAILS on 5551e69: each send counted once, whatever the number of pieces in it."""
    antes = time.time()
    p = subprocess.Popen([sys.executable, "-c", PARTES_DE_UM_BYTE])
    _espera(b, lambda: p.poll() is not None)
    segundos = int(time.time() - antes) + 2
    # The channel of the BCC engine can also lose pieces: what the quota refused is counted apart.
    cortadas = b.cortes().get((5, COMUM), 0)
    assert p.wait() == 0
    b.sondar(300)
    meus = [e for e in b.trechos if e.pid == p.pid]
    assert 400 <= len(meus) <= 500 * segundos and cortadas > 100, (len(meus), segundos, cortadas)


CLIENTE_TLS = """
import socket, sys, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.43", 443))
s.listen(5)
hello = bytes(bytearray.fromhex(sys.argv[1]))
for modo in ("inteiro", "cabecalho", "vetor", "pedacos"):
    c = socket.create_connection(("127.0.0.43", 443))
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if modo == "inteiro":
        c.sendall(hello)
    elif modo == "cabecalho":
        c.sendall(hello[:5])
        time.sleep(0.05)
        c.sendall(hello[5:])
    elif modo == "vetor":
        c.sendmsg([hello[:5], hello[5:40], hello[40:]])
    else:
        for i in range(0, len(hello), 100):
            c.sendall(hello[i:i + 100])
    c.sendall(b"y" * 9000)
    c.close()
"""


def test_nome_tls_de_um_clienthello_em_varios_envios(b):
    """FAILS on 6a05f87 (F-701): only the first bytes of each send were read, and only of a whole one."""
    nome = b"nome.do.servidor.example"
    sni = struct.pack(">HBH", len(nome) + 3, 0, len(nome)) + nome
    ext = struct.pack(">HH", 51, 1300) + b"\0" * 1300 + struct.pack(">HH", 0, len(sni)) + sni
    corpo = b"\3\3" + b"\0" * 32 + b"\0" + struct.pack(">H", 2) + b"\x13\1\1\0" + struct.pack(">H", len(ext)) + ext
    hello = b"\x16\3\1" + struct.pack(">H", len(corpo) + 4) + b"\1\0" + struct.pack(">H", len(corpo)) + corpo
    p = subprocess.Popen([sys.executable, "-c", CLIENTE_TLS, "".join("%02x" % x for x in bytearray(hello))])
    juntos, nomes = NomesTls(), []

    def lidos():
        for e in b.trechos:
            if e.pid == p.pid:
                achado = juntos.receber(int(e.conexao), int(e.uid), int(e.posicao),
                                        bytes(bytearray(e.payload))[:e.payload_len])
                nomes.extend([achado] if achado else [])
        del b.trechos[:]
        return len(nomes) >= 4
    _espera(b, lidos)
    assert p.wait() == 0
    assert nomes == [nome.decode()] * 4


class _Motor(object):
    """Backend with the sums of a process that ended and gave its PID to another."""

    def somas_de_io(self):
        return [(700, 10, 0, 0, 0, 5000), (700, 0, 99, 0, 0, 9000)]

    def por_pid(self, mapa):
        return [(700, 7, 5000)] if mapa == "net_bytes_sent" else []


def _engine():
    m = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    m.tree = ProcessTree()
    m.backend, m.lock, m.modo, m.em_janela = _Motor(), threading.RLock(), "gatilho", True
    no = m.tree.add_or_update(700, 1, "outro", 0, 0) or m.tree.nodes[700]
    no.start_ticks = 9000
    return m, no


def test_pid_usado_de_novo_nao_herda_o_que_o_anterior_leu():
    """FAILS on 6a05f87: the sums came by PID, and the new process got the bytes of the one before."""
    m, no = _engine()
    m._collect_io_counters()
    assert (no.read_bytes_delta, no.write_bytes_delta) == (0, 99)
    assert m._mesmo_processo(700, 5000 * 10000000, em_ns=True) is None
    assert m._mesmo_processo(700, 9000 * 10000000 + 5, em_ns=True) is no
    assert m._mesmo_processo(700, 0) is no and m._mesmo_processo(701, 9000) is None


def test_nome_tls_sem_a_ultima_parte_chega_ao_processo():
    """FAILS on ff28199: without the last piece, the name already received was not kept anywhere."""
    from tests.test_sni_parse import _sem_a_ultima_parte

    class Evento(object):
        pid, inicio, uid, conexao, comm = 700, 9000 * 10000000, 1000, 5, b"outro\0"

    def manda(m):
        for Evento.posicao, parte in _sem_a_ultima_parte(True):
            Evento.payload, Evento.payload_len = parte + b"\0" * (512 - len(parte)), len(parte)
            m._handle_tls_event(Evento())
    for modo in ("captura", "continuo"):
        m, no = _engine()
        m.modo, m.running, m.poll_thread, m._inicio_janela = modo, True, None, 0
        manda(m)
        # Read when the window closes, not left for the next capture.
        m.stop()
        assert "exemplo.com" in no.tls_sni, modo
    m, no = _engine()
    m.modo, m.em_janela, m.vigilancia = "continuo", False, Vigilancia()
    m.eventos_perdidos, m._execucoes = 0, E.Execucoes()
    manda(m)
    m._nomes_tls()._relogio = lambda: time.time() + 60
    assert [r["arquivo"] for r in m.recolher_vigilancia()["registros"] if r["tipo"] == "Y"] == ["exemplo.com"]


def test_somas_do_modo_continuo_separam_o_pid_usado_de_novo():
    """FAILS on 6a05f87: one sum with what two processes did."""
    v = Vigilancia()
    v.somar(700, "a", "R", 10, inicio=5000)
    v.somar(700, "b", "R", 3, inicio=9000)
    v.somar(700, "a", "R", 1, inicio=5000)
    assert v._somados["700"]["lidos"] == 11 and v._somados["700/9000"]["lidos"] == 3


def test_recusas_somadas_por_usuario_e_guardadas():
    """What was refused before the map of places was emptied stays in the total."""
    r = Recusas()
    r.guardar([(1000, 5), (2 << 32 | 1000, 1), (COMUNS, 6), (1001, 0)])
    assert r.total([(1000, 2)], 3, {"vfs_read": 4}) == {"UID 1000": 8, "mapas": 3, "vfs_read": 4}
    assert separa_chave(9000 << 32 | 700) == (700, 9000)
